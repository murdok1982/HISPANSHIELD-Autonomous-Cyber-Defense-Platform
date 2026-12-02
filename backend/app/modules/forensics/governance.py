"""Forensic governance: legal holds and signed, verifiable evidence manifests."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.crypto import hmac_sha256_hex
from app.core.db import utcnow
from app.core.errors import Conflict, NotFound
from app.models.events import Alert
from app.models.forensics import EvidenceManifest, LegalHold
from app.models.incidents import Evidence, IncidentTimeline
from app.modules.forensics import service as forensic_service
from app.modules.forensics.schemas import (
    EvidenceDriftOut,
    LegalHoldCreate,
    ManifestVerifyOut,
)

MANIFEST_VERSION = "evidence-manifest-v1"
SIGNING_CONTEXT = "hispanshield-evidence-manifest"


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _signature(org_id: UUID, manifest_sha256: str) -> tuple[str | None, str | None]:
    key = settings.audit_hmac_key
    if not key:
        return None, None
    payload = f"{MANIFEST_VERSION}:{org_id}:{manifest_sha256}".encode()
    return hmac_sha256_hex(key, payload), settings.audit_hmac_key_id


def get_hold(db: Session, org_id: UUID, hold_id: UUID) -> LegalHold:
    hold = db.get(LegalHold, hold_id)
    if hold is None or hold.org_id != org_id:
        raise NotFound("Legal hold")
    return hold


def get_manifest(db: Session, org_id: UUID, manifest_id: UUID) -> EvidenceManifest:
    manifest = db.get(EvidenceManifest, manifest_id)
    if manifest is None or manifest.org_id != org_id:
        raise NotFound("Evidence manifest")
    return manifest


def create_hold(db: Session, org_id: UUID, payload: LegalHoldCreate, *, actor: str | None) -> LegalHold:
    if payload.scope == "case":
        incident = forensic_service.get_incident(db, org_id, payload.incident_id)  # type: ignore[arg-type]
        existing = db.execute(
            select(LegalHold).where(
                LegalHold.org_id == org_id,
                LegalHold.incident_id == incident.id,
                LegalHold.status == "active",
            )
        ).scalar_one_or_none()
    else:
        evidence = forensic_service.get_evidence(db, org_id, payload.evidence_id)  # type: ignore[arg-type]
        existing = db.execute(
            select(LegalHold).where(
                LegalHold.org_id == org_id,
                LegalHold.evidence_id == evidence.id,
                LegalHold.status == "active",
            )
        ).scalar_one_or_none()
    if existing is not None:
        raise Conflict("An active legal hold already exists for this target")
    hold = LegalHold(
        org_id=org_id,
        incident_id=payload.incident_id,
        evidence_id=payload.evidence_id,
        scope=payload.scope,
        status="active",
        reason=payload.reason,
        authority=payload.authority,
        reference=payload.reference,
        retain_until=payload.retain_until,
        placed_by=actor,
        metadata_json=payload.metadata,
    )
    db.add(hold)
    db.flush()
    return hold


def release_hold(db: Session, org_id: UUID, hold_id: UUID, reason: str, *, actor: str | None) -> LegalHold:
    hold = get_hold(db, org_id, hold_id)
    if hold.status == "released":
        raise Conflict("Legal hold is already released")
    hold.status = "released"
    hold.released_by = actor
    hold.released_at = utcnow()
    hold.release_reason = reason
    db.flush()
    return hold


def active_holds(
    db: Session, org_id: UUID, *, incident_id: UUID | None = None, evidence_id: UUID | None = None
) -> list[LegalHold]:
    stmt = select(LegalHold).where(LegalHold.org_id == org_id, LegalHold.status == "active")
    if incident_id is not None:
        stmt = stmt.where(LegalHold.incident_id == incident_id)
    if evidence_id is not None:
        stmt = stmt.where(LegalHold.evidence_id == evidence_id)
    return list(db.execute(stmt.order_by(LegalHold.placed_at.desc())).scalars())


def case_on_hold(db: Session, org_id: UUID, incident_id: UUID) -> bool:
    return bool(active_holds(db, org_id, incident_id=incident_id)) or bool(
        db.execute(
            select(LegalHold.id)
            .join(Evidence, Evidence.id == LegalHold.evidence_id)
            .where(
                LegalHold.org_id == org_id,
                LegalHold.status == "active",
                Evidence.incident_id == incident_id,
            )
            .limit(1)
        ).scalar_one_or_none()
    )


def assert_not_on_hold(
    db: Session, org_id: UUID, *, incident_id: UUID | None = None, evidence_id: UUID | None = None
) -> None:
    """Fail closed when a destructive operation targets preserved evidence."""
    if incident_id is not None and case_on_hold(db, org_id, incident_id):
        raise Conflict("Case is under legal hold and cannot be deleted or altered")
    if evidence_id is not None:
        holds = active_holds(db, org_id, evidence_id=evidence_id)
        evidence = forensic_service.get_evidence(db, org_id, evidence_id)
        if holds or (evidence.incident_id and case_on_hold(db, org_id, evidence.incident_id)):
            raise Conflict("Evidence is under legal hold")


def build_manifest(db: Session, org_id: UUID, incident_id: UUID, *, actor: str | None) -> EvidenceManifest:
    incident = forensic_service.get_incident(db, org_id, incident_id)
    evidence_items = list(
        db.execute(
            select(Evidence)
            .where(Evidence.org_id == org_id, Evidence.incident_id == incident.id)
            .order_by(Evidence.collected_at.asc(), Evidence.id.asc())
        ).scalars()
    )
    timeline = list(
        db.execute(
            select(IncidentTimeline)
            .where(IncidentTimeline.org_id == org_id, IncidentTimeline.incident_id == incident.id)
            .order_by(IncidentTimeline.at.asc())
        ).scalars()
    )
    alerts = list(
        db.execute(
            select(Alert)
            .where(Alert.org_id == org_id, Alert.incident_id == incident.id)
            .order_by(Alert.created_at.asc())
        ).scalars()
    )
    holds = active_holds(db, org_id, incident_id=incident.id)

    entries: list[dict[str, Any]] = []
    verified = missing = mismatched = 0
    for evidence in evidence_items:
        path, error = forensic_service.evidence_file_state(evidence)
        computed: str | None = None
        size: int | None = None
        if path is not None:
            computed, size = forensic_service.hash_file(path)
            if computed == evidence.sha256:
                status = "verified"
                verified += 1
            else:
                status = "mismatch"
                mismatched += 1
        else:
            status = "missing" if error == "file_missing" else "error"
            if status == "missing":
                missing += 1
        entries.append(
            {
                "id": str(evidence.id),
                "kind": evidence.kind,
                "title": evidence.title,
                "expected_sha256": evidence.sha256,
                "computed_sha256": computed,
                "size_bytes": size if size is not None else evidence.size_bytes,
                "status": status,
                "sealed": evidence.sealed,
                "collected_at": evidence.collected_at.isoformat(),
                "collected_by": evidence.collected_by,
                "custody_entries": len(evidence.chain_of_custody or []),
                "custody_sha256": _sha256(_canonical(evidence.chain_of_custody or [])),
            }
        )

    generated_at = utcnow()
    manifest: dict[str, Any] = {
        "manifest_version": MANIFEST_VERSION,
        "generated_at": generated_at.isoformat(),
        "org_id": str(org_id),
        "case": {
            "id": str(incident.id),
            "ref": incident.ref,
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "detected_at": incident.detected_at.isoformat(),
            "closed_at": incident.closed_at.isoformat() if incident.closed_at else None,
        },
        "legal_holds": [
            {
                "id": str(hold.id),
                "scope": hold.scope,
                "reason": hold.reason,
                "authority": hold.authority,
                "reference": hold.reference,
                "placed_at": hold.placed_at.isoformat(),
            }
            for hold in holds
        ],
        "evidence": entries,
        "timeline": {
            "count": len(timeline),
            "sha256": _sha256(_canonical([entry.summary for entry in timeline])),
        },
        "alerts": {
            "count": len(alerts),
            "sha256": _sha256(_canonical([alert.title for alert in alerts])),
        },
        "counts": {
            "evidence": len(entries),
            "verified": verified,
            "missing": missing,
            "mismatched": mismatched,
        },
        "disclaimer": (
            "Integrity manifest generated from stored metadata and current file hashes. "
            "It proves what the platform observed at generation time; it is not a legal opinion."
        ),
    }
    digest = _sha256(_canonical(manifest))
    signature, key_id = _signature(org_id, digest)
    record = EvidenceManifest(
        org_id=org_id,
        incident_id=incident.id,
        manifest=manifest,
        sha256=digest,
        signature=signature,
        key_id=key_id,
        evidence_count=len(entries),
        missing_count=missing,
        created_by=actor,
    )
    db.add(record)
    db.flush()
    return record


def verify_manifest(db: Session, org_id: UUID, manifest_id: UUID) -> ManifestVerifyOut:
    record = get_manifest(db, org_id, manifest_id)
    verified_at = utcnow()
    recomputed = _sha256(_canonical(record.manifest))
    hash_valid = recomputed == record.sha256
    expected, _key_id = _signature(org_id, record.sha256)
    signature_valid: bool | None
    if record.signature is None:
        signature_valid = None
    else:
        import hmac

        signature_valid = bool(expected and record.signature and hmac.compare_digest(expected, record.signature))

    drift: list[EvidenceDriftOut] = []
    for entry in record.manifest.get("evidence", []):
        try:
            evidence_id = UUID(str(entry.get("id")))
        except (ValueError, TypeError):
            continue
        evidence = db.get(Evidence, evidence_id)
        if evidence is None or evidence.org_id != org_id:
            drift.append(
                EvidenceDriftOut(
                    evidence_id=evidence_id,
                    expected_sha256=str(entry.get("expected_sha256", "")),
                    computed_sha256=None,
                    status="missing_record",
                )
            )
            continue
        path, error = forensic_service.evidence_file_state(evidence)
        if path is None:
            drift.append(
                EvidenceDriftOut(
                    evidence_id=evidence_id,
                    expected_sha256=evidence.sha256,
                    computed_sha256=None,
                    status="missing" if error == "file_missing" else "error",
                )
            )
            continue
        computed, _size = forensic_service.hash_file(path)
        if computed != entry.get("expected_sha256"):
            drift.append(
                EvidenceDriftOut(
                    evidence_id=evidence_id,
                    expected_sha256=str(entry.get("expected_sha256", "")),
                    computed_sha256=computed,
                    status="mismatch",
                )
            )
    if not hash_valid:
        status = "manifest_tampered"
    elif record.signature is not None and not signature_valid:
        status = "signature_invalid"
    elif drift:
        status = "evidence_drift"
    elif record.signature is None:
        status = "unsigned"
    else:
        status = "verified"
    return ManifestVerifyOut(
        manifest_id=record.id,
        status=status,
        manifest_hash_valid=hash_valid,
        signature_valid=signature_valid,
        evidence_matches=not drift,
        checked_evidence=len(record.manifest.get("evidence", [])),
        drift=drift,
        verified_at=verified_at,
    )


def manifest_list(db: Session, org_id: UUID, incident_id: UUID | None) -> list[EvidenceManifest]:
    stmt = select(EvidenceManifest).where(EvidenceManifest.org_id == org_id)
    if incident_id is not None:
        stmt = stmt.where(EvidenceManifest.incident_id == incident_id)
    return list(db.execute(stmt.order_by(EvidenceManifest.created_at.desc())).scalars())


def utcnow_iso() -> str:
    return datetime.now(UTC).isoformat()
