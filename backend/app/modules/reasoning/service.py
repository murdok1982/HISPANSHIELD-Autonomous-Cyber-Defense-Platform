"""Evidence reasoning service: traceable claims, citation grading and review."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.core.errors import Conflict, Forbidden, NotFound, ValidationFailure
from app.models.incidents import Incident
from app.models.reasoning import ClaimEvidenceLink, ReasoningClaim, ReasoningEvidence
from app.modules.reasoning.schemas import (
    CitationIssueOut,
    CitationValidationOut,
    ClaimCreate,
    ClaimDetailOut,
    ClaimOut,
    ClaimPatch,
    ClaimReview,
    ContradictionOut,
    EvidenceCreate,
    EvidenceOut,
    GroundingOut,
    LinkCreate,
    LinkOut,
    ReasoningSummaryOut,
    validate_source_ref,
)

HASH_RE = re.compile(r"^[a-f0-9]{64}$")
TERMINAL_STATUSES = {"accepted", "rejected"}


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def get_claim(db: Session, org_id: UUID, claim_id: UUID) -> ReasoningClaim:
    claim = db.get(ReasoningClaim, claim_id)
    if claim is None or claim.org_id != org_id:
        raise NotFound("Claim")
    return claim


def get_evidence(db: Session, org_id: UUID, evidence_id: UUID) -> ReasoningEvidence:
    evidence = db.get(ReasoningEvidence, evidence_id)
    if evidence is None or evidence.org_id != org_id:
        raise NotFound("Evidence")
    return evidence


def _validate_incident(db: Session, org_id: UUID, incident_id: UUID | None) -> None:
    if incident_id is None:
        return
    incident = db.get(Incident, incident_id)
    if incident is None or incident.org_id != org_id:
        raise NotFound("Incident")


def create_claim(db: Session, org_id: UUID, payload: ClaimCreate, *, actor: str | None) -> ReasoningClaim:
    _validate_incident(db, org_id, payload.incident_id)
    claim = ReasoningClaim(
        org_id=org_id,
        incident_id=payload.incident_id,
        subject_key=payload.subject_key,
        statement=payload.statement,
        claim_type=payload.claim_type,
        polarity=payload.polarity,
        confidence=payload.confidence,
        status="draft",
        created_by=actor,
        metadata_json=payload.metadata,
    )
    db.add(claim)
    db.flush()
    return claim


def patch_claim(db: Session, org_id: UUID, claim_id: UUID, payload: ClaimPatch, *, actor: str | None) -> ReasoningClaim:
    claim = get_claim(db, org_id, claim_id)
    if claim.status in TERMINAL_STATUSES:
        raise Conflict("Accepted or rejected claims are immutable; create a new claim instead")
    if payload.statement is not None:
        claim.statement = payload.statement.strip()
    if payload.claim_type is not None:
        claim.claim_type = payload.claim_type
    if payload.polarity is not None:
        claim.polarity = payload.polarity
    if payload.confidence is not None:
        claim.confidence = payload.confidence
    if payload.metadata is not None:
        claim.metadata_json = payload.metadata
    claim.updated_at = utcnow()
    db.flush()
    return claim


def create_evidence(db: Session, org_id: UUID, payload: EvidenceCreate, *, actor: str | None) -> ReasoningEvidence:
    _validate_incident(db, org_id, payload.incident_id)
    evidence = ReasoningEvidence(
        org_id=org_id,
        incident_id=payload.incident_id,
        kind=payload.kind,
        title=payload.title,
        source_ref=payload.source_ref,
        content_hash=payload.content_hash,
        observed_at=payload.observed_at or utcnow(),
        provenance=payload.provenance,
        untrusted=payload.untrusted,
        metadata_json=payload.metadata,
        created_by=actor,
    )
    db.add(evidence)
    db.flush()
    return evidence


def _citation_issue(evidence: ReasoningEvidence) -> str | None:
    """Return ``None`` when the citation can be verified, otherwise the reason."""
    try:
        validate_source_ref(evidence.kind, evidence.source_ref)
    except ValueError as exc:
        return str(exc)
    if evidence.kind in {"document", "external", "forensic"} and (
        not evidence.content_hash or not HASH_RE.match(evidence.content_hash)
    ):
        return "missing_or_invalid_content_hash"
    if evidence.observed_at is None:
        return "missing_observation_time"
    if evidence.observed_at is not None and _as_utc(evidence.observed_at) > utcnow():
        return "observation_in_the_future"
    if evidence.kind == "external":
        host = urlsplit(evidence.source_ref).hostname or ""
        if not host or host.lower() in {"localhost", "127.0.0.1", "::1"}:
            return "external_source_must_be_public"
    return None


def link_evidence(
    db: Session, org_id: UUID, claim_id: UUID, payload: LinkCreate, *, actor: str | None
) -> ClaimEvidenceLink:
    claim = get_claim(db, org_id, claim_id)
    evidence = get_evidence(db, org_id, payload.evidence_id)
    if claim.status in TERMINAL_STATUSES:
        raise Conflict("Accepted or rejected claims are immutable")
    if claim.incident_id and evidence.incident_id and claim.incident_id != evidence.incident_id:
        raise ValidationFailure([{"field": "evidence_id", "message": "Evidence belongs to a different incident"}])
    existing = db.execute(
        select(ClaimEvidenceLink).where(
            ClaimEvidenceLink.org_id == org_id,
            ClaimEvidenceLink.claim_id == claim.id,
            ClaimEvidenceLink.evidence_id == evidence.id,
            ClaimEvidenceLink.relation == payload.relation,
        )
    ).scalar_one_or_none()
    if existing is not None:
        existing.strength = payload.strength
        existing.notes = payload.notes
        existing.citation_valid = _citation_issue(evidence) is None
        db.flush()
        return existing

    link = ClaimEvidenceLink(
        org_id=org_id,
        claim_id=claim.id,
        evidence_id=evidence.id,
        relation=payload.relation,
        strength=payload.strength,
        citation_valid=_citation_issue(evidence) is None,
        notes=payload.notes,
        created_by=actor,
    )
    db.add(link)
    db.flush()

    relations = set(
        db.execute(
            select(ClaimEvidenceLink.relation).where(
                ClaimEvidenceLink.org_id == org_id, ClaimEvidenceLink.claim_id == claim.id
            )
        ).scalars()
    )
    if "supports" in relations and "refutes" in relations:
        claim.status = "needs_review"
        claim.claim_type = "contradiction" if claim.claim_type != "contradiction" else claim.claim_type
        claim.updated_at = utcnow()
    db.flush()
    return link


def grounding(db: Session, org_id: UUID, claim: ReasoningClaim) -> GroundingOut:
    rows = list(
        db.execute(
            select(ClaimEvidenceLink, ReasoningEvidence)
            .join(ReasoningEvidence, ReasoningEvidence.id == ClaimEvidenceLink.evidence_id)
            .where(
                ClaimEvidenceLink.org_id == org_id,
                ClaimEvidenceLink.claim_id == claim.id,
                ReasoningEvidence.org_id == org_id,
            )
        ).all()
    )
    support = refute = context = 0
    valid = invalid = 0
    sources: set[tuple[str, str]] = set()
    reasons: list[str] = []
    for link, evidence in rows:
        if link.relation == "supports":
            support += 1
        elif link.relation == "refutes":
            refute += 1
        else:
            context += 1
        if _citation_issue(evidence) is None:
            valid += 1
            sources.add((evidence.kind, evidence.source_ref))
        else:
            invalid += 1
            reasons.append(f"CRC: evidence {evidence.id} has an invalid citation")
    if support and refute:
        verdict = "contradicted"
        reasons.append("Both supporting and refuting evidence exist")
    elif support:
        verdict = "supported"
    elif claim.claim_type == "unknown" and not refute:
        verdict = "unknown"
        reasons.append("No supporting evidence has been linked")
    else:
        verdict = "unsupported"
        reasons.append("No valid supporting evidence has been linked")
    if invalid:
        reasons.append(f"{invalid} citation(s) failed validation")
    grounded = bool(support and not refute and valid)
    return GroundingOut(
        claim_id=claim.id,
        claim_type=claim.claim_type,
        status=claim.status,
        verdict=verdict,  # type: ignore[arg-type]
        support_count=support,
        refute_count=refute,
        context_count=context,
        valid_citations=valid,
        invalid_citations=invalid,
        source_diversity=len(sources),
        grounded=grounded,
        reasons=reasons,
    )


def claim_detail(db: Session, org_id: UUID, claim_id: UUID) -> ClaimDetailOut:
    claim = get_claim(db, org_id, claim_id)
    rows = list(
        db.execute(
            select(ClaimEvidenceLink, ReasoningEvidence)
            .join(ReasoningEvidence, ReasoningEvidence.id == ClaimEvidenceLink.evidence_id)
            .where(
                ClaimEvidenceLink.org_id == org_id,
                ClaimEvidenceLink.claim_id == claim.id,
                ReasoningEvidence.org_id == org_id,
            )
            .order_by(ClaimEvidenceLink.created_at.asc())
        ).all()
    )
    links = [
        LinkOut(
            **LinkOut.model_validate(link).model_dump(exclude={"evidence"}),
            evidence=EvidenceOut.model_validate(evidence),
        )
        for link, evidence in rows
    ]
    return ClaimDetailOut(
        **ClaimOut.model_validate(claim).model_dump(),
        links=links,
        grounding=grounding(db, org_id, claim),
    )


def review_claim(
    db: Session,
    org_id: UUID,
    claim_id: UUID,
    payload: ClaimReview,
    *,
    reviewer: str | None,
) -> ReasoningClaim:
    claim = get_claim(db, org_id, claim_id)
    if reviewer and claim.created_by and reviewer == claim.created_by:
        raise Forbidden("A claim cannot be reviewed by its own author (separation of duties)")
    if payload.decision == "accepted":
        current = grounding(db, org_id, claim)
        if current.refute_count and current.support_count:
            raise Conflict(
                "A claim with both supporting and refuting evidence needs manual resolution",
                code="claim_contradicted",
                details=[{"field": "evidence", "message": reason} for reason in current.reasons],
            )
        if claim.claim_type in {"fact", "observed"}:
            if not current.grounded or current.support_count == 0:
                raise Conflict(
                    "A fact or observation can only be accepted with valid supporting evidence",
                    code="claim_not_grounded",
                    details=[{"field": "evidence", "message": reason} for reason in current.reasons],
                )
        elif claim.claim_type in {"inference", "hypothesis"}:
            if current.support_count + current.context_count == 0:
                raise Conflict(
                    "An inference or hypothesis requires at least one linked evidence item",
                    code="claim_not_grounded",
                )
        elif claim.claim_type == "contradiction" and not (current.support_count and current.refute_count):
            raise Conflict("A contradiction claim requires supporting and refuting evidence")
    if payload.decision not in {"in_review", "accepted", "rejected", "needs_review"}:
        raise ValidationFailure([{"field": "decision", "message": "Unsupported decision"}])
    claim.status = payload.decision
    claim.reviewed_by = reviewer
    claim.reviewed_at = utcnow()
    claim.review_note = payload.note
    claim.updated_at = utcnow()
    db.flush()
    return claim


def contradictions(db: Session, org_id: UUID) -> list[ContradictionOut]:
    asserts = select(ReasoningClaim).where(
        ReasoningClaim.org_id == org_id,
        ReasoningClaim.polarity == "asserts",
        ReasoningClaim.status != "rejected",
    )
    denies = select(ReasoningClaim).where(
        ReasoningClaim.org_id == org_id,
        ReasoningClaim.polarity == "denies",
        ReasoningClaim.status != "rejected",
    )
    assert_rows = list(db.execute(asserts).scalars())
    deny_rows = list(db.execute(denies).scalars())
    by_subject: dict[str, list[ReasoningClaim]] = {}
    for claim in assert_rows:
        by_subject.setdefault(claim.subject_key, []).append(claim)
    results: list[ContradictionOut] = []
    for denied in deny_rows:
        for asserted in by_subject.get(denied.subject_key, []):
            results.append(
                ContradictionOut(
                    subject_key=asserted.subject_key,
                    assert_claim_id=asserted.id,
                    deny_claim_id=denied.id,
                    assert_statement=asserted.statement,
                    deny_statement=denied.statement,
                    assert_status=asserted.status,
                    deny_status=denied.status,
                    incident_id=asserted.incident_id or denied.incident_id,
                )
            )
    return results


def validate_citations(db: Session, org_id: UUID) -> CitationValidationOut:
    rows = list(
        db.execute(
            select(ClaimEvidenceLink, ReasoningEvidence)
            .join(ReasoningEvidence, ReasoningEvidence.id == ClaimEvidenceLink.evidence_id)
            .where(ClaimEvidenceLink.org_id == org_id, ReasoningEvidence.org_id == org_id)
        ).all()
    )
    issues: list[CitationIssueOut] = []
    valid = invalid = 0
    for link, evidence in rows:
        issue = _citation_issue(evidence)
        link.citation_valid = issue is None
        if issue is None:
            valid += 1
        else:
            invalid += 1
            issues.append(
                CitationIssueOut(
                    link_id=link.id,
                    claim_id=link.claim_id,
                    evidence_id=evidence.id,
                    issue=issue,
                    source_ref=evidence.source_ref,
                )
            )
    db.flush()
    return CitationValidationOut(checked=len(rows), valid=valid, invalid=invalid, issues=issues[:200])


def summary(db: Session, org_id: UUID) -> ReasoningSummaryOut:
    total = db.execute(
        select(func.count()).select_from(ReasoningClaim).where(ReasoningClaim.org_id == org_id)
    ).scalar_one()
    accepted = db.execute(
        select(func.count())
        .select_from(ReasoningClaim)
        .where(ReasoningClaim.org_id == org_id, ReasoningClaim.status == "accepted")
    ).scalar_one()
    draft = db.execute(
        select(func.count())
        .select_from(ReasoningClaim)
        .where(ReasoningClaim.org_id == org_id, ReasoningClaim.status == "draft")
    ).scalar_one()
    needs_review = db.execute(
        select(func.count())
        .select_from(ReasoningClaim)
        .where(ReasoningClaim.org_id == org_id, ReasoningClaim.status == "needs_review")
    ).scalar_one()
    evidence_total = db.execute(
        select(func.count()).select_from(ReasoningEvidence).where(ReasoningEvidence.org_id == org_id)
    ).scalar_one()
    type_rows = db.execute(
        select(ReasoningClaim.claim_type, func.count())
        .where(ReasoningClaim.org_id == org_id)
        .group_by(ReasoningClaim.claim_type)
    ).all()
    facts_without_evidence = 0
    fact_claims = list(
        db.execute(
            select(ReasoningClaim).where(
                ReasoningClaim.org_id == org_id, ReasoningClaim.claim_type.in_(("fact", "observed"))
            )
        ).scalars()
    )
    for claim in fact_claims:
        linked = db.execute(
            select(func.count())
            .select_from(ClaimEvidenceLink)
            .where(
                ClaimEvidenceLink.org_id == org_id,
                ClaimEvidenceLink.claim_id == claim.id,
                ClaimEvidenceLink.relation == "supports",
            )
        ).scalar_one()
        if not linked:
            facts_without_evidence += 1
    invalid_citations = db.execute(
        select(func.count())
        .select_from(ClaimEvidenceLink)
        .where(ClaimEvidenceLink.org_id == org_id, ClaimEvidenceLink.citation_valid.is_(False))
    ).scalar_one()
    return ReasoningSummaryOut(
        claims_total=total,
        claims_accepted=accepted,
        claims_draft=draft,
        claims_needs_review=needs_review,
        facts_without_evidence=facts_without_evidence,
        evidence_total=evidence_total,
        contradictions=len(contradictions(db, org_id)),
        invalid_citations=invalid_citations,
        by_claim_type={row[0]: row[1] for row in type_rows},
    )


def evidence_view(evidence: ReasoningEvidence) -> EvidenceOut:
    return EvidenceOut.model_validate(evidence)


def claim_view(claim: ReasoningClaim) -> ClaimOut:
    return ClaimOut.model_validate(claim)


def incident_claims(db: Session, org_id: UUID, incident_id: UUID) -> list[ReasoningClaim]:
    _validate_incident(db, org_id, incident_id)
    return list(
        db.execute(
            select(ReasoningClaim)
            .where(ReasoningClaim.org_id == org_id, ReasoningClaim.incident_id == incident_id)
            .order_by(ReasoningClaim.created_at.asc())
        ).scalars()
    )


def claim_evidence_ids(db: Session, org_id: UUID, claim_id: UUID) -> list[UUID]:
    return list(
        db.execute(
            select(ClaimEvidenceLink.evidence_id).where(
                ClaimEvidenceLink.org_id == org_id, ClaimEvidenceLink.claim_id == claim_id
            )
        ).scalars()
    )


def metadata_snapshot(claim: ReasoningClaim) -> dict[str, Any]:
    return {
        "claim_type": claim.claim_type,
        "status": claim.status,
        "subject_key": claim.subject_key,
    }
