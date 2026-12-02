"""Evidence reasoning API: claims, citations, grounding and independent review."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select

from app.core.deps import RequestContext, require_permission
from app.core.schemas import Page, paginate
from app.models.reasoning import ClaimEvidenceLink, ReasoningClaim, ReasoningEvidence
from app.modules.reasoning import service
from app.modules.reasoning.schemas import (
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
)

router = APIRouter(prefix="/reasoning", tags=["Evidence Reasoning"])


@router.get("/summary", response_model=ReasoningSummaryOut, summary="Reasoning quality counters")
def summary(ctx: RequestContext = Depends(require_permission("reasoning:read"))) -> ReasoningSummaryOut:
    return service.summary(ctx.db, ctx.org.id)


@router.get("/claims", response_model=Page[ClaimOut], summary="List claims")
def list_claims(
    ctx: RequestContext = Depends(require_permission("reasoning:read")),
    incident_id: UUID | None = Query(default=None),
    status: str | None = Query(default=None, max_length=20),
    claim_type: str | None = Query(default=None, max_length=20),
    q: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> Page[ClaimOut]:
    stmt = select(ReasoningClaim).where(ReasoningClaim.org_id == ctx.org.id)
    if incident_id:
        stmt = stmt.where(ReasoningClaim.incident_id == incident_id)
    if status:
        stmt = stmt.where(ReasoningClaim.status == status)
    if claim_type:
        stmt = stmt.where(ReasoningClaim.claim_type == claim_type)
    if q:
        needle = f"%{q.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(ReasoningClaim.statement).like(needle),
                func.lower(ReasoningClaim.subject_key).like(needle),
            )
        )
    stmt = stmt.order_by(ReasoningClaim.created_at.desc(), ReasoningClaim.id.asc())
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(ctx.db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars())
    return Page[ClaimOut](**paginate([service.claim_view(row) for row in rows], int(total), page, page_size))


@router.post("/claims", response_model=ClaimOut, status_code=201, summary="Record a claim")
def create_claim(
    payload: ClaimCreate, ctx: RequestContext = Depends(require_permission("reasoning:write"))
) -> ClaimOut:
    claim = service.create_claim(ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="reasoning.claim.create",
        resource_type="reasoning_claim",
        resource_id=str(claim.id),
        payload={"claim_type": claim.claim_type, "incident_id": str(claim.incident_id or "")},
    )
    ctx.db.commit()
    return service.claim_view(claim)


@router.get("/claims/{claim_id}", response_model=ClaimDetailOut, summary="Claim with evidence and grounding")
def claim_detail(claim_id: UUID, ctx: RequestContext = Depends(require_permission("reasoning:read"))) -> ClaimDetailOut:
    return service.claim_detail(ctx.db, ctx.org.id, claim_id)


@router.get("/claims/{claim_id}/grounding", response_model=GroundingOut, summary="Recompute grounding")
def claim_grounding(
    claim_id: UUID, ctx: RequestContext = Depends(require_permission("reasoning:read"))
) -> GroundingOut:
    claim = service.get_claim(ctx.db, ctx.org.id, claim_id)
    return service.grounding(ctx.db, ctx.org.id, claim)


@router.patch("/claims/{claim_id}", response_model=ClaimOut, summary="Edit an unaccepted claim")
def patch_claim(
    claim_id: UUID,
    payload: ClaimPatch,
    ctx: RequestContext = Depends(require_permission("reasoning:write")),
) -> ClaimOut:
    claim = service.patch_claim(ctx.db, ctx.org.id, claim_id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="reasoning.claim.update",
        resource_type="reasoning_claim",
        resource_id=str(claim.id),
        payload={"claim_type": claim.claim_type},
    )
    ctx.db.commit()
    return service.claim_view(claim)


@router.post("/claims/{claim_id}/evidence", response_model=LinkOut, summary="Link evidence to a claim")
def link_evidence(
    claim_id: UUID,
    payload: LinkCreate,
    ctx: RequestContext = Depends(require_permission("reasoning:write")),
) -> LinkOut:
    link = service.link_evidence(ctx.db, ctx.org.id, claim_id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="reasoning.claim.link_evidence",
        resource_type="reasoning_claim",
        resource_id=str(link.claim_id),
        payload={"evidence_id": str(link.evidence_id), "relation": link.relation},
    )
    ctx.db.commit()
    return LinkOut.model_validate(link)


@router.post("/claims/{claim_id}/review", response_model=ClaimOut, summary="Independent review decision")
def review_claim(
    claim_id: UUID,
    payload: ClaimReview,
    ctx: RequestContext = Depends(require_permission("reasoning:review")),
) -> ClaimOut:
    claim = service.review_claim(
        ctx.db,
        ctx.org.id,
        claim_id,
        payload,
        reviewer=ctx.actor_email or ctx.actor_id,
    )
    ctx.audit(
        action="reasoning.claim.review",
        resource_type="reasoning_claim",
        resource_id=str(claim.id),
        payload={"decision": claim.status, "claim_type": claim.claim_type},
    )
    ctx.db.commit()
    return service.claim_view(claim)


@router.get("/evidence", response_model=Page[EvidenceOut], summary="List reasoning evidence")
def list_evidence(
    ctx: RequestContext = Depends(require_permission("reasoning:read")),
    incident_id: UUID | None = Query(default=None),
    kind: str | None = Query(default=None, max_length=30),
    q: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> Page[EvidenceOut]:
    stmt = select(ReasoningEvidence).where(ReasoningEvidence.org_id == ctx.org.id)
    if incident_id:
        stmt = stmt.where(ReasoningEvidence.incident_id == incident_id)
    if kind:
        stmt = stmt.where(ReasoningEvidence.kind == kind)
    if q:
        needle = f"%{q.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(ReasoningEvidence.title).like(needle),
                func.lower(ReasoningEvidence.source_ref).like(needle),
            )
        )
    stmt = stmt.order_by(ReasoningEvidence.observed_at.desc(), ReasoningEvidence.id.asc())
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(ctx.db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars())
    return Page[EvidenceOut](**paginate([service.evidence_view(row) for row in rows], int(total), page, page_size))


@router.post("/evidence", response_model=EvidenceOut, status_code=201, summary="Record provenance-backed evidence")
def create_evidence(
    payload: EvidenceCreate, ctx: RequestContext = Depends(require_permission("reasoning:write"))
) -> EvidenceOut:
    evidence = service.create_evidence(ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="reasoning.evidence.create",
        resource_type="reasoning_evidence",
        resource_id=str(evidence.id),
        payload={"kind": evidence.kind, "has_hash": bool(evidence.content_hash)},
    )
    ctx.db.commit()
    return service.evidence_view(evidence)


@router.get("/evidence/{evidence_id}", response_model=EvidenceOut, summary="Evidence detail")
def evidence_detail(
    evidence_id: UUID, ctx: RequestContext = Depends(require_permission("reasoning:read"))
) -> EvidenceOut:
    evidence = service.get_evidence(ctx.db, ctx.org.id, evidence_id)
    return service.evidence_view(evidence)


@router.get(
    "/claims/{claim_id}/evidence",
    response_model=list[LinkOut],
    summary="List the evidence linked to a claim",
)
def claim_links(claim_id: UUID, ctx: RequestContext = Depends(require_permission("reasoning:read"))) -> list[LinkOut]:
    service.get_claim(ctx.db, ctx.org.id, claim_id)
    rows = list(
        ctx.db.execute(
            select(ClaimEvidenceLink, ReasoningEvidence)
            .join(ReasoningEvidence, ReasoningEvidence.id == ClaimEvidenceLink.evidence_id)
            .where(
                ClaimEvidenceLink.org_id == ctx.org.id,
                ClaimEvidenceLink.claim_id == claim_id,
                ReasoningEvidence.org_id == ctx.org.id,
            )
        ).all()
    )
    return [
        LinkOut(
            **LinkOut.model_validate(link).model_dump(exclude={"evidence"}),
            evidence=service.evidence_view(evidence),
        )
        for link, evidence in rows
    ]


@router.get("/contradictions", response_model=list[ContradictionOut], summary="Opposing claims on the same subject")
def contradictions(ctx: RequestContext = Depends(require_permission("reasoning:read"))) -> list[ContradictionOut]:
    return service.contradictions(ctx.db, ctx.org.id)


@router.post(
    "/validate-citations",
    response_model=CitationValidationOut,
    summary="Recompute citation validity for every evidence link",
)
def validate_citations(
    ctx: RequestContext = Depends(require_permission("reasoning:write")),
) -> CitationValidationOut:
    result = service.validate_citations(ctx.db, ctx.org.id)
    ctx.audit(
        action="reasoning.citations.validate",
        resource_type="reasoning_claim",
        payload={"checked": result.checked, "valid": result.valid, "invalid": result.invalid},
    )
    ctx.db.commit()
    return result
