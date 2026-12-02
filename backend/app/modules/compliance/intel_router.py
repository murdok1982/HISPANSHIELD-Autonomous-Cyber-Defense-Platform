"""European compliance intelligence API (NIS2, RoPA, DPIA, evidence expiry)."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select

from app.core.deps import RequestContext, require_permission
from app.core.schemas import Page, paginate
from app.models.compliance_intel import (
    DataProtectionImpactAssessment,
    NIS2Notification,
    ProcessingActivity,
)
from app.modules.compliance import intel_service
from app.modules.compliance.intel_schemas import (
    ComplianceIntelSummaryOut,
    DpiaCreate,
    DpiaDecision,
    DpiaOut,
    DpiaPatch,
    EvidenceGapOut,
    EvidenceLinkOut,
    EvidenceLinkPatch,
    NIS2Advance,
    NIS2Create,
    NIS2Out,
    NIS2SummaryOut,
    RopaCreate,
    RopaOut,
    RopaPatch,
)

router = APIRouter(tags=["Compliance Intelligence"])


# --------------------------------------------------------------------------- #
# NIS2 notification tracker
# --------------------------------------------------------------------------- #
@router.get("/nis2/summary", response_model=NIS2SummaryOut, summary="NIS2 deadline and lateness counters")
def nis2_summary(ctx: RequestContext = Depends(require_permission("compliance:read"))) -> NIS2SummaryOut:
    return intel_service.nis2_summary(ctx.db, ctx.org.id)


@router.get(
    "/nis2/notifications",
    response_model=Page[NIS2Out],
    summary="List NIS2 notification trackers",
)
def list_nis2(
    ctx: RequestContext = Depends(require_permission("compliance:read")),
    status: str | None = Query(default=None, max_length=20),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> Page[NIS2Out]:
    stmt = select(NIS2Notification).where(NIS2Notification.org_id == ctx.org.id)
    if status:
        stmt = stmt.where(NIS2Notification.status == status)
    stmt = stmt.order_by(NIS2Notification.detected_at.desc(), NIS2Notification.id.asc())
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(ctx.db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars())
    return Page[NIS2Out](**paginate([intel_service.nis2_view(row) for row in rows], int(total), page, page_size))


@router.post(
    "/nis2/notifications",
    response_model=NIS2Out,
    status_code=201,
    summary="Create the 24h/72h/1-month NIS2 tracker for an incident",
)
def create_nis2(payload: NIS2Create, ctx: RequestContext = Depends(require_permission("compliance:write"))) -> NIS2Out:
    row = intel_service.create_nis2(ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="compliance.nis2.create",
        resource_type="nis2_notification",
        resource_id=str(row.id),
        payload={"incident_id": str(row.incident_id)},
    )
    ctx.db.commit()
    return intel_service.nis2_view(row)


@router.get(
    "/nis2/notifications/{notification_id}",
    response_model=NIS2Out,
    summary="NIS2 tracker detail with live deadline status",
)
def nis2_detail(notification_id: UUID, ctx: RequestContext = Depends(require_permission("compliance:read"))) -> NIS2Out:
    row = intel_service.get_nis2(ctx.db, ctx.org.id, notification_id)
    return intel_service.nis2_view(row)


@router.post(
    "/nis2/notifications/{notification_id}/advance",
    response_model=NIS2Out,
    summary="Record the next NIS2 stage (sequential, deadline-aware)",
)
def advance_nis2(
    notification_id: UUID,
    payload: NIS2Advance,
    ctx: RequestContext = Depends(require_permission("compliance:write")),
) -> NIS2Out:
    row = intel_service.advance_nis2(
        ctx.db, ctx.org.id, notification_id, payload, actor=ctx.actor_email or ctx.actor_id
    )
    ctx.audit(
        action="compliance.nis2.advance",
        resource_type="nis2_notification",
        resource_id=str(row.id),
        payload={"stage": row.status, "late": row.late},
    )
    ctx.db.commit()
    return intel_service.nis2_view(row)


# --------------------------------------------------------------------------- #
# RoPA
# --------------------------------------------------------------------------- #
@router.get("/ropa", response_model=Page[RopaOut], summary="List processing activities (RoPA)")
def list_ropa(
    ctx: RequestContext = Depends(require_permission("compliance:read")),
    status: str | None = Query(default=None, max_length=20),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> Page[RopaOut]:
    stmt = select(ProcessingActivity).where(ProcessingActivity.org_id == ctx.org.id)
    if status:
        stmt = stmt.where(ProcessingActivity.status == status)
    stmt = stmt.order_by(ProcessingActivity.name.asc(), ProcessingActivity.id.asc())
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(ctx.db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars())
    return Page[RopaOut](**paginate([intel_service.ropa_view(row) for row in rows], int(total), page, page_size))


@router.post("/ropa", response_model=RopaOut, status_code=201, summary="Create a processing activity")
def create_ropa(payload: RopaCreate, ctx: RequestContext = Depends(require_permission("compliance:write"))) -> RopaOut:
    row = intel_service.create_ropa(ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="compliance.ropa.create",
        resource_type="processing_activity",
        resource_id=str(row.id),
        payload={"status": row.status, "transfers": row.international_transfers},
    )
    ctx.db.commit()
    return intel_service.ropa_view(row)


@router.get("/ropa/{activity_id}", response_model=RopaOut, summary="Processing activity detail")
def ropa_detail(activity_id: UUID, ctx: RequestContext = Depends(require_permission("compliance:read"))) -> RopaOut:
    return intel_service.ropa_view(intel_service.get_ropa(ctx.db, ctx.org.id, activity_id))


@router.patch("/ropa/{activity_id}", response_model=RopaOut, summary="Update a processing activity")
def patch_ropa(
    activity_id: UUID,
    payload: RopaPatch,
    ctx: RequestContext = Depends(require_permission("compliance:write")),
) -> RopaOut:
    row = intel_service.patch_ropa(ctx.db, ctx.org.id, activity_id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="compliance.ropa.update",
        resource_type="processing_activity",
        resource_id=str(row.id),
        payload={"status": row.status},
    )
    ctx.db.commit()
    return intel_service.ropa_view(row)


# --------------------------------------------------------------------------- #
# DPIA
# --------------------------------------------------------------------------- #
@router.get("/dpia", response_model=Page[DpiaOut], summary="List data protection impact assessments")
def list_dpia(
    ctx: RequestContext = Depends(require_permission("compliance:read")),
    status: str | None = Query(default=None, max_length=20),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> Page[DpiaOut]:
    stmt = select(DataProtectionImpactAssessment).where(DataProtectionImpactAssessment.org_id == ctx.org.id)
    if status:
        stmt = stmt.where(DataProtectionImpactAssessment.status == status)
    stmt = stmt.order_by(DataProtectionImpactAssessment.created_at.desc())
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(ctx.db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars())
    return Page[DpiaOut](**paginate([intel_service.dpia_view(row) for row in rows], int(total), page, page_size))


@router.post("/dpia", response_model=DpiaOut, status_code=201, summary="Create a DPIA")
def create_dpia(payload: DpiaCreate, ctx: RequestContext = Depends(require_permission("compliance:write"))) -> DpiaOut:
    row = intel_service.create_dpia(ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="compliance.dpia.create",
        resource_type="dpia",
        resource_id=str(row.id),
        payload={"residual_risk": row.residual_risk},
    )
    ctx.db.commit()
    return intel_service.dpia_view(row)


@router.get("/dpia/{dpia_id}", response_model=DpiaOut, summary="DPIA detail")
def dpia_detail(dpia_id: UUID, ctx: RequestContext = Depends(require_permission("compliance:read"))) -> DpiaOut:
    return intel_service.dpia_view(intel_service.get_dpia(ctx.db, ctx.org.id, dpia_id))


@router.patch("/dpia/{dpia_id}", response_model=DpiaOut, summary="Edit a draft or rejected DPIA")
def patch_dpia(
    dpia_id: UUID,
    payload: DpiaPatch,
    ctx: RequestContext = Depends(require_permission("compliance:write")),
) -> DpiaOut:
    row = intel_service.patch_dpia(ctx.db, ctx.org.id, dpia_id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="compliance.dpia.update",
        resource_type="dpia",
        resource_id=str(row.id),
    )
    ctx.db.commit()
    return intel_service.dpia_view(row)


@router.post(
    "/dpia/{dpia_id}/decision",
    response_model=DpiaOut,
    summary="Submit, approve (second reviewer) or reject a DPIA",
)
def decide_dpia(
    dpia_id: UUID,
    payload: DpiaDecision,
    ctx: RequestContext = Depends(require_permission("compliance:write")),
) -> DpiaOut:
    row = intel_service.decide_dpia(ctx.db, ctx.org.id, dpia_id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="compliance.dpia.decision",
        resource_type="dpia",
        resource_id=str(row.id),
        payload={"decision": row.status, "expires_at": row.expires_at.isoformat() if row.expires_at else None},
    )
    ctx.db.commit()
    return intel_service.dpia_view(row)


# --------------------------------------------------------------------------- #
# Evidence expiry and gaps
# --------------------------------------------------------------------------- #
@router.get(
    "/evidence-expiry",
    response_model=list[EvidenceLinkOut],
    summary="Evidence links by expiration status",
)
def evidence_expiry(
    ctx: RequestContext = Depends(require_permission("compliance:read")),
    status: str | None = Query(default=None, pattern="^(valid|expiring_soon|expired|unverified|missing)$"),
    assessment_id: UUID | None = Query(default=None),
) -> list[EvidenceLinkOut]:
    return intel_service.evidence_links(ctx.db, ctx.org.id, status=status, assessment_id=assessment_id)


@router.post(
    "/evidence-links/{link_id}/verify",
    response_model=EvidenceLinkOut,
    summary="Verify an evidence link and optionally set its expiry",
)
def verify_evidence_link(
    link_id: UUID,
    payload: EvidenceLinkPatch,
    ctx: RequestContext = Depends(require_permission("compliance:assess")),
) -> EvidenceLinkOut:
    link = intel_service.verify_evidence_link(
        ctx.db, ctx.org.id, link_id, payload, actor=ctx.actor_email or ctx.actor_id
    )
    ctx.audit(
        action="compliance.evidence.verify",
        resource_type="control_evidence_link",
        resource_id=str(link.id),
        payload={"verified": link.verified, "expires_at": link.expires_at.isoformat() if link.expires_at else None},
    )
    ctx.db.commit()
    return intel_service.evidence_link_view(ctx.db, ctx.org.id, link.id)


@router.get(
    "/assessments/{assessment_id}/evidence-gaps",
    response_model=EvidenceGapOut,
    summary="Missing, expired and unverified evidence for an assessment",
)
def evidence_gaps(
    assessment_id: UUID, ctx: RequestContext = Depends(require_permission("compliance:read"))
) -> EvidenceGapOut:
    return intel_service.evidence_gaps(ctx.db, ctx.org.id, assessment_id)


@router.get(
    "/intel/summary",
    response_model=ComplianceIntelSummaryOut,
    summary="Cross-framework compliance intelligence counters",
)
def intel_summary(
    ctx: RequestContext = Depends(require_permission("compliance:read")),
) -> ComplianceIntelSummaryOut:
    return intel_service.intel_summary(ctx.db, ctx.org.id)
