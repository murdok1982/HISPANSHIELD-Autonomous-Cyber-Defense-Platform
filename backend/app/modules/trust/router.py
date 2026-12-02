"""Trust center API: audit anchoring, chain health and build provenance."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select

from app.core.deps import RequestContext, require_permission
from app.models.core import AuditCheckpoint
from app.modules.trust import service
from app.modules.trust.schemas import (
    AnchorCreate,
    AnchorOut,
    AnchorVerify,
    BuildTrustOut,
    CheckpointExportOut,
    TrustSummaryOut,
)

router = APIRouter(prefix="/trust", tags=["Trust Center"])


@router.get("/summary", response_model=TrustSummaryOut, summary="Audit, security and build trust posture")
def trust_summary(ctx: RequestContext = Depends(require_permission("audit:verify"))) -> TrustSummaryOut:
    return service.summary(ctx.db, ctx.org.id)


@router.get("/build-info", response_model=BuildTrustOut, summary="Version, schema head and SBOM provenance")
def build_info(ctx: RequestContext = Depends(require_permission("audit:verify"))) -> BuildTrustOut:
    return service.build_info(ctx.db)


@router.get(
    "/checkpoints",
    response_model=list[CheckpointExportOut],
    summary="Exportable signed audit checkpoints with canonical payload hash",
)
def list_checkpoints(
    ctx: RequestContext = Depends(require_permission("audit:verify")),
    limit: int = Query(default=20, ge=1, le=100),
) -> list[CheckpointExportOut]:
    rows = list(
        ctx.db.execute(
            select(AuditCheckpoint)
            .where(AuditCheckpoint.org_id == ctx.org.id)
            .order_by(AuditCheckpoint.created_at.desc())
            .limit(limit)
        ).scalars()
    )
    return [service.export_payload(row) for row in rows]


@router.get(
    "/checkpoints/{checkpoint_id}/export",
    response_model=CheckpointExportOut,
    summary="Canonical checkpoint export ready for external anchoring",
)
def export_checkpoint(
    checkpoint_id: UUID, ctx: RequestContext = Depends(require_permission("audit:verify"))
) -> CheckpointExportOut:
    checkpoint = service.get_checkpoint(ctx.db, ctx.org.id, checkpoint_id)
    ctx.audit(
        action="trust.checkpoint.export",
        resource_type="audit_checkpoint",
        resource_id=str(checkpoint.id),
        payload={"head_hash": checkpoint.head_hash, "record_count": checkpoint.record_count},
    )
    ctx.db.commit()
    return service.export_payload(checkpoint)


@router.get("/anchors", response_model=list[AnchorOut], summary="List external audit anchors")
def list_anchors(
    ctx: RequestContext = Depends(require_permission("audit:verify")),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[AnchorOut]:
    return [AnchorOut.model_validate(row) for row in service.list_anchors(ctx.db, ctx.org.id, limit)]


@router.post("/anchors", response_model=AnchorOut, status_code=201, summary="Record an external checkpoint anchor")
def create_anchor(
    payload: AnchorCreate, ctx: RequestContext = Depends(require_permission("audit:verify"))
) -> AnchorOut:
    anchor = service.create_anchor(ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="trust.anchor.create",
        resource_type="audit_checkpoint_anchor",
        resource_id=str(anchor.id),
        payload={
            "checkpoint_id": str(anchor.checkpoint_id),
            "anchor_type": anchor.anchor_type,
            "external_id": anchor.external_id,
        },
    )
    ctx.db.commit()
    return AnchorOut.model_validate(anchor)


@router.post(
    "/anchors/{anchor_id}/verify",
    response_model=AnchorOut,
    summary="Verify the anchor binding and checkpoint signature",
)
def verify_anchor(
    anchor_id: UUID,
    payload: AnchorVerify,
    ctx: RequestContext = Depends(require_permission("audit:verify")),
) -> AnchorOut:
    anchor = service.verify_anchor(ctx.db, ctx.org.id, anchor_id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="trust.anchor.verify",
        resource_type="audit_checkpoint_anchor",
        resource_id=str(anchor.id),
        outcome="success" if anchor.status == "verified" else "failure",
        payload={"status": anchor.status},
    )
    ctx.db.commit()
    return AnchorOut.model_validate(anchor)
