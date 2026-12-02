"""Trust center service: checkpoint anchoring, chain health and build provenance."""

from __future__ import annotations

import hashlib
import json
import platform
import re
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Any
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.audit import verify_audit_chain, verify_audit_checkpoint
from app.core.config import settings
from app.core.db import utcnow
from app.core.errors import Conflict, NotFound, ValidationFailure
from app.models.core import AuditCheckpoint
from app.models.trust import AuditCheckpointAnchor
from app.modules.trust.schemas import (
    AnchorCreate,
    AnchorVerify,
    AuditTrustOut,
    BuildTrustOut,
    CheckpointExportOut,
    SecurityTrustOut,
    TrustSummaryOut,
)

CANONICAL_FORMAT = "hispanshield-audit-checkpoint-v1"
REPO_ROOT = Path(__file__).resolve().parents[4]
MIGRATIONS_DIR = REPO_ROOT / "backend" / "migrations" / "versions"
SBOM_DIR = REPO_ROOT / ".factory" / "EVIDENCE" / "sbom"


def _canonical_export(checkpoint: AuditCheckpoint) -> dict[str, Any]:
    return {
        "format": CANONICAL_FORMAT,
        "checkpoint_id": str(checkpoint.id),
        "org_id": str(checkpoint.org_id) if checkpoint.org_id else None,
        "head_hash": checkpoint.head_hash,
        "record_count": checkpoint.record_count,
        "key_id": checkpoint.key_id,
        "signature": checkpoint.signature,
        "created_at": checkpoint.created_at.astimezone(UTC).isoformat(),
    }


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def export_payload(checkpoint: AuditCheckpoint) -> CheckpointExportOut:
    payload = _canonical_export(checkpoint)
    digest = _sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return CheckpointExportOut(
        **payload,
        payload_sha256=digest,
    )


def get_checkpoint(db: Session, org_id: UUID, checkpoint_id: UUID) -> AuditCheckpoint:
    checkpoint = db.get(AuditCheckpoint, checkpoint_id)
    if checkpoint is None or checkpoint.org_id != org_id:
        raise NotFound("Audit checkpoint")
    return checkpoint


def get_anchor(db: Session, org_id: UUID, anchor_id: UUID) -> AuditCheckpointAnchor:
    anchor = db.get(AuditCheckpointAnchor, anchor_id)
    if anchor is None or anchor.org_id != org_id:
        raise NotFound("Audit anchor")
    return anchor


def create_anchor(db: Session, org_id: UUID, payload: AnchorCreate, *, actor: str | None) -> AuditCheckpointAnchor:
    checkpoint = get_checkpoint(db, org_id, payload.checkpoint_id)
    expected = export_payload(checkpoint).payload_sha256
    if payload.payload_sha256 != expected:
        raise ValidationFailure(
            [
                {
                    "field": "payload_sha256",
                    "message": "Hash does not match the canonical checkpoint export",
                }
            ]
        )
    existing = db.execute(
        select(AuditCheckpointAnchor).where(
            AuditCheckpointAnchor.checkpoint_id == checkpoint.id,
            AuditCheckpointAnchor.external_id == payload.external_id,
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise Conflict("This checkpoint is already anchored under that external identifier")
    anchor = AuditCheckpointAnchor(
        org_id=org_id,
        checkpoint_id=checkpoint.id,
        anchor_type=payload.anchor_type,
        external_id=payload.external_id,
        payload_sha256=payload.payload_sha256,
        status="recorded",
        note=payload.note,
        anchored_by=actor,
    )
    db.add(anchor)
    db.flush()
    return anchor


def verify_anchor(
    db: Session,
    org_id: UUID,
    anchor_id: UUID,
    payload: AnchorVerify,
    *,
    actor: str | None,
) -> AuditCheckpointAnchor:
    anchor = get_anchor(db, org_id, anchor_id)
    checkpoint = get_checkpoint(db, org_id, anchor.checkpoint_id)
    expected = export_payload(checkpoint).payload_sha256
    checkpoint_signature_valid = verify_audit_checkpoint(checkpoint)
    if not checkpoint_signature_valid:
        anchor.status = "failed"
        anchor.note = "Checkpoint signature could not be verified with the configured keys"
    elif payload.payload_sha256 != expected or payload.payload_sha256 != anchor.payload_sha256:
        anchor.status = "mismatch"
        anchor.note = "Supplied payload hash does not match the stored anchor"
    else:
        anchor.status = "verified"
    anchor.verified_at = utcnow()
    anchor.verified_by = actor
    db.flush()
    return anchor


def list_anchors(db: Session, org_id: UUID, limit: int = 100) -> list[AuditCheckpointAnchor]:
    return list(
        db.execute(
            select(AuditCheckpointAnchor)
            .where(AuditCheckpointAnchor.org_id == org_id)
            .order_by(AuditCheckpointAnchor.anchored_at.desc())
            .limit(max(1, min(limit, 500)))
        ).scalars()
    )


def _migration_heads() -> tuple[list[str], dict[str, list[str]]]:
    revisions: set[str] = set()
    referenced: set[str] = set()
    down_map: dict[str, list[str]] = {}
    if not MIGRATIONS_DIR.is_dir():
        return [], {}
    for path in MIGRATIONS_DIR.glob("*.py"):
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        revision_match = re.search(r"^revision\s*=\s*['\"]([^'\"]+)['\"]", content, re.MULTILINE)
        if not revision_match:
            continue
        revision = revision_match.group(1)
        revisions.add(revision)
        down_match = re.search(r"^down_revision\s*=\s*(.+)$", content, re.MULTILINE)
        downs: list[str] = []
        if down_match:
            downs = re.findall(r"['\"]([^'\"]+)['\"]", down_match.group(1))
        down_map[revision] = downs
        referenced.update(downs)
    return sorted(revisions - referenced), down_map


def migration_current(db: Session) -> str | None:
    try:
        return db.execute(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    except Exception:  # noqa: BLE001 - a fresh database has no alembic_version yet
        return None


def build_info(db: Session) -> BuildTrustOut:
    try:
        app_version = package_version("hispanshield")
    except PackageNotFoundError:
        app_version = "0.1.3"
    heads, _down_map = _migration_heads()
    current = migration_current(db)
    head = heads[0] if len(heads) == 1 else ",".join(heads)
    sbom_files: list[str] = []
    if SBOM_DIR.is_dir():
        sbom_files = sorted(path.name for path in SBOM_DIR.iterdir() if path.is_file())[:20]
    try:
        from app.api.router import _MOUNTED

        domains = len(_MOUNTED)
    except Exception:  # pragma: no cover - defensive
        domains = 0
    return BuildTrustOut(
        version=app_version,
        python_version=platform.python_version(),
        migration_current=current,
        migration_head=head or None,
        migration_current_matches_head=bool(current and current == head),
        sbom_artifacts=sbom_files,
        mounted_domains=domains,
    )


def summary(db: Session, org_id: UUID) -> TrustSummaryOut:
    chain = verify_audit_chain(db, org_id)
    checkpoints = db.execute(
        select(func.count()).select_from(AuditCheckpoint).where(AuditCheckpoint.org_id == org_id)
    ).scalar_one()
    anchors_total = db.execute(
        select(func.count()).select_from(AuditCheckpointAnchor).where(AuditCheckpointAnchor.org_id == org_id)
    ).scalar_one()
    anchors_verified = db.execute(
        select(func.count())
        .select_from(AuditCheckpointAnchor)
        .where(
            AuditCheckpointAnchor.org_id == org_id,
            AuditCheckpointAnchor.status == "verified",
        )
    ).scalar_one()
    return TrustSummaryOut(
        organization_id=org_id,
        generated_at=utcnow(),
        audit=AuditTrustOut(
            chain_valid=bool(chain.get("valid", False)),
            checked=int(chain.get("checked", 0)),
            first_divergence=chain.get("first_divergence"),
            checkpoints=int(checkpoints),
            anchors=int(anchors_total),
            verified_anchors=int(anchors_verified),
            hmac_configured=bool(settings.audit_hmac_key),
            key_id=settings.audit_hmac_key_id,
        ),
        security=SecurityTrustOut(
            debug=settings.debug,
            rate_limit_enabled=settings.rate_limit_enabled,
            audit_require_hmac=settings.audit_require_hmac,
            cookie_secure=settings.cookie_secure,
            openapi_exposed=not settings.is_production,
            allowed_origins=len(settings.allowed_origins),
            environment=settings.env,
        ),
        build=build_info(db),
        dependencies={
            "pip_audit": "not_run_in_runtime",
            "npm_audit": "not_run_in_runtime",
            "sbom": "present" if SBOM_DIR.is_dir() else "not_found",
            "trivy": "ci_only",
        },
        disclaimer=(
            "This trust summary reflects the state of this deployment at generation time. "
            "It is operational evidence, not an independent audit opinion."
        ),
    )


def upcoming_utc() -> datetime:
    return datetime.now(UTC)
