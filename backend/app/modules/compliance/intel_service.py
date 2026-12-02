"""Compliance intelligence service: NIS2 deadlines, RoPA, DPIA and evidence expiry."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.core.errors import Conflict, Forbidden, NotFound, ValidationFailure
from app.models.compliance import (
    ComplianceAssessment,
    ComplianceControl,
    ComplianceControlStatus,
    ComplianceFramework,
    ControlEvidenceLink,
)
from app.models.compliance_intel import (
    DataProtectionImpactAssessment,
    NIS2Notification,
    ProcessingActivity,
)
from app.models.incidents import Evidence, Incident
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

NIS2_STAGE_ORDER = {"draft": 0, "early_warning": 1, "notification": 2, "final_report": 3, "closed": 4}
EARLY_WARNING = timedelta(hours=24)
NOTIFICATION = timedelta(hours=72)
FINAL_REPORT = timedelta(days=30)
EXPIRING_SOON = timedelta(days=30)


def _aware_required(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=utcnow().tzinfo)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return _aware_required(value)


def _get_incident(db: Session, org_id: UUID, incident_id: UUID) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None or incident.org_id != org_id:
        raise NotFound("Incident")
    return incident


def get_nis2(db: Session, org_id: UUID, notification_id: UUID) -> NIS2Notification:
    row = db.get(NIS2Notification, notification_id)
    if row is None or row.org_id != org_id:
        raise NotFound("NIS2 notification")
    return row


def nis2_view(row: NIS2Notification) -> NIS2Out:
    now = utcnow()
    return NIS2Out(
        **NIS2Out.model_validate(row).model_dump(
            exclude={"early_warning_overdue", "notification_overdue", "final_report_overdue"}
        ),
        early_warning_overdue=row.early_warning_sent_at is None and _aware_required(row.early_warning_due_at) < now,
        notification_overdue=row.notification_sent_at is None and _aware_required(row.notification_due_at) < now,
        final_report_overdue=row.final_report_sent_at is None and _aware_required(row.final_report_due_at) < now,
    )


def create_nis2(db: Session, org_id: UUID, payload: NIS2Create, *, actor: str | None) -> NIS2Notification:
    incident = _get_incident(db, org_id, payload.incident_id)
    existing = db.execute(
        select(NIS2Notification).where(NIS2Notification.org_id == org_id, NIS2Notification.incident_id == incident.id)
    ).scalar_one_or_none()
    if existing is not None:
        raise Conflict("An NIS2 tracker already exists for this incident")
    detected = _aware(incident.detected_at) or utcnow()
    row = NIS2Notification(
        org_id=org_id,
        incident_id=incident.id,
        status="draft",
        authority=payload.authority,
        reference=payload.reference,
        detected_at=detected,
        early_warning_due_at=detected + EARLY_WARNING,
        notification_due_at=detected + NOTIFICATION,
        final_report_due_at=detected + FINAL_REPORT,
        notes=payload.notes,
        evidence_refs=payload.evidence_refs,
        created_by=actor,
    )
    db.add(row)
    db.flush()
    return row


def advance_nis2(
    db: Session, org_id: UUID, notification_id: UUID, payload: NIS2Advance, *, actor: str | None
) -> NIS2Notification:
    row = get_nis2(db, org_id, notification_id)
    current = NIS2_STAGE_ORDER[row.status]
    target = NIS2_STAGE_ORDER[payload.stage]
    if target <= current:
        raise Conflict(f"Cannot move NIS2 notification backwards from {row.status} to {payload.stage}")
    if target != current + 1:
        raise Conflict(
            "NIS2 stages must be sequential; next is "
            f"{next(k for k, v in NIS2_STAGE_ORDER.items() if v == current + 1)}"
        )
    now = utcnow()
    due = {
        "early_warning": row.early_warning_due_at,
        "notification": row.notification_due_at,
        "final_report": row.final_report_due_at,
    }.get(payload.stage)
    if due is not None and now > _aware_required(due):
        row.late = True
    if payload.stage == "early_warning":
        row.early_warning_sent_at = now
    elif payload.stage == "notification":
        row.notification_sent_at = now
        if row.early_warning_sent_at is None:
            raise Conflict("The 24h early warning must be recorded before the 72h notification")
    elif payload.stage == "final_report":
        row.final_report_sent_at = now
        if row.notification_sent_at is None:
            raise Conflict("The 72h notification must be recorded before the final report")
    elif payload.stage == "closed" and row.final_report_sent_at is None:
        raise Conflict("The final report must be recorded before closing the notification")
    row.status = payload.stage
    if payload.reference:
        row.reference = payload.reference
    if payload.notes:
        row.notes = payload.notes
    row.updated_at = now
    db.flush()
    return row


def nis2_summary(db: Session, org_id: UUID) -> NIS2SummaryOut:
    rows = list(db.execute(select(NIS2Notification).where(NIS2Notification.org_id == org_id)).scalars())
    now = utcnow()
    by_status: dict[str, int] = {}
    early = notification = final = late = 0
    for row in rows:
        by_status[row.status] = by_status.get(row.status, 0) + 1
        if row.late:
            late += 1
        if row.early_warning_sent_at is None and _aware_required(row.early_warning_due_at) < now:
            early += 1
        if row.notification_sent_at is None and _aware_required(row.notification_due_at) < now:
            notification += 1
        if row.final_report_sent_at is None and _aware_required(row.final_report_due_at) < now:
            final += 1
    return NIS2SummaryOut(
        total=len(rows),
        by_status=by_status,
        early_warning_overdue=early,
        notification_overdue=notification,
        final_report_overdue=final,
        late=late,
    )


def get_ropa(db: Session, org_id: UUID, activity_id: UUID) -> ProcessingActivity:
    row = db.get(ProcessingActivity, activity_id)
    if row is None or row.org_id != org_id:
        raise NotFound("Processing activity")
    return row


def create_ropa(db: Session, org_id: UUID, payload: RopaCreate, *, actor: str | None) -> ProcessingActivity:
    existing = db.execute(
        select(ProcessingActivity).where(ProcessingActivity.org_id == org_id, ProcessingActivity.name == payload.name)
    ).scalar_one_or_none()
    if existing is not None:
        raise Conflict("A processing activity with that name already exists")
    row = ProcessingActivity(
        org_id=org_id,
        name=payload.name,
        purpose=payload.purpose,
        lawful_basis=payload.lawful_basis,
        data_categories=payload.data_categories,
        data_subjects=payload.data_subjects,
        recipients=payload.recipients,
        international_transfers=payload.international_transfers,
        transfer_safeguards=payload.transfer_safeguards,
        retention_period=payload.retention_period,
        security_measures=payload.security_measures,
        controller=payload.controller,
        dpo=payload.dpo,
        status=payload.status,
        review_due_at=payload.review_due_at,
        metadata_json=payload.metadata,
        created_by=actor,
    )
    db.add(row)
    db.flush()
    return row


def patch_ropa(
    db: Session, org_id: UUID, activity_id: UUID, payload: RopaPatch, *, actor: str | None
) -> ProcessingActivity:
    row = get_ropa(db, org_id, activity_id)
    data = payload.model_dump(exclude_unset=True)
    metadata = data.pop("metadata", None)
    for key, value in data.items():
        setattr(row, key, value)
    if metadata is not None:
        row.metadata_json = metadata
    safeguards = row.transfer_safeguards or ""
    if row.international_transfers and not safeguards.strip():
        raise ValidationFailure(
            [{"field": "transfer_safeguards", "message": "International transfers require safeguards"}]
        )
    if row.status == "active" and not row.security_measures:
        raise ValidationFailure(
            [{"field": "security_measures", "message": "Active processing requires security measures"}]
        )
    row.updated_at = utcnow()
    db.flush()
    return row


def ropa_view(row: ProcessingActivity) -> RopaOut:
    return RopaOut.model_validate(row)


def get_dpia(db: Session, org_id: UUID, dpia_id: UUID) -> DataProtectionImpactAssessment:
    row = db.get(DataProtectionImpactAssessment, dpia_id)
    if row is None or row.org_id != org_id:
        raise NotFound("DPIA")
    return row


def create_dpia(db: Session, org_id: UUID, payload: DpiaCreate, *, actor: str | None) -> DataProtectionImpactAssessment:
    if payload.processing_activity_id is not None:
        get_ropa(db, org_id, payload.processing_activity_id)
    row = DataProtectionImpactAssessment(
        org_id=org_id,
        processing_activity_id=payload.processing_activity_id,
        title=payload.title,
        description=payload.description,
        necessity_assessment=payload.necessity_assessment,
        risks=payload.risks,
        mitigations=payload.mitigations,
        residual_risk=payload.residual_risk,
        residual_risk_score=payload.residual_risk_score,
        status="draft",
        expires_at=payload.expires_at,
        metadata_json=payload.metadata,
        created_by=actor,
    )
    db.add(row)
    db.flush()
    return row


def patch_dpia(
    db: Session, org_id: UUID, dpia_id: UUID, payload: DpiaPatch, *, actor: str | None
) -> DataProtectionImpactAssessment:
    row = get_dpia(db, org_id, dpia_id)
    if row.status in {"in_review", "approved"}:
        raise Conflict("Submitted or approved DPIAs are immutable; create a revision instead")
    data = payload.model_dump(exclude_unset=True)
    metadata = data.pop("metadata", None)
    for key, value in data.items():
        setattr(row, key, value)
    if metadata is not None:
        row.metadata_json = metadata
    row.updated_at = utcnow()
    db.flush()
    return row


def decide_dpia(
    db: Session, org_id: UUID, dpia_id: UUID, payload: DpiaDecision, *, actor: str | None
) -> DataProtectionImpactAssessment:
    row = get_dpia(db, org_id, dpia_id)
    now = utcnow()
    if payload.decision == "in_review":
        if row.status not in {"draft", "rejected"}:
            raise Conflict("Only draft or rejected DPIAs can be submitted for review")
        row.status = "in_review"
        row.reviewed_by = actor
        row.reviewed_at = now
        row.reject_reason = None
    elif payload.decision == "approved":
        if row.status != "in_review":
            raise Conflict("A DPIA must be in review before approval")
        if actor and row.created_by and actor == row.created_by:
            raise Forbidden("A DPIA cannot be approved by its author")
        if actor and row.reviewed_by and actor == row.reviewed_by:
            raise Forbidden("Approval requires a second reviewer distinct from the first")
        if not row.risks or not row.mitigations:
            raise Conflict("DPIA approval requires documented risks and mitigations")
        row.status = "approved"
        row.approved_by = actor
        row.approved_at = now
        if payload.expires_at is not None:
            row.expires_at = payload.expires_at
    else:
        if row.status != "in_review":
            raise Conflict("Only a DPIA in review can be rejected")
        if not (payload.note or "").strip():
            raise ValidationFailure([{"field": "note", "message": "A rejection requires a reason"}])
        row.status = "rejected"
        row.reject_reason = payload.note
        row.reviewed_by = actor
        row.reviewed_at = now
    row.updated_at = now
    db.flush()
    return row


def dpia_view(row: DataProtectionImpactAssessment) -> DpiaOut:
    expired = bool(row.expires_at and _aware_required(row.expires_at) <= utcnow())
    return DpiaOut.model_validate(row).model_copy(update={"expired": expired})


def evidence_link_status(link: ControlEvidenceLink, now: datetime | None = None) -> str:
    moment = now or utcnow()
    if link.evidence_id is None:
        return "missing"
    expires = _aware(link.expires_at)
    if expires is not None and expires <= moment:
        return "expired"
    if expires is not None and expires <= moment + EXPIRING_SOON:
        return "expiring_soon"
    if not link.verified:
        return "unverified"
    return "valid"


def evidence_links(
    db: Session, org_id: UUID, *, status: str | None = None, assessment_id: UUID | None = None
) -> list[EvidenceLinkOut]:
    stmt = (
        select(
            ControlEvidenceLink,
            ComplianceControlStatus,
            ComplianceControl,
            ComplianceAssessment,
            ComplianceFramework,
            Evidence,
        )
        .join(ComplianceControlStatus, ComplianceControlStatus.id == ControlEvidenceLink.control_status_id)
        .join(ComplianceControl, ComplianceControl.id == ComplianceControlStatus.control_id)
        .join(ComplianceAssessment, ComplianceAssessment.id == ComplianceControlStatus.assessment_id)
        .join(ComplianceFramework, ComplianceFramework.id == ComplianceAssessment.framework_id)
        .outerjoin(Evidence, Evidence.id == ControlEvidenceLink.evidence_id)
        .where(
            ControlEvidenceLink.org_id == org_id,
            ComplianceAssessment.org_id == org_id,
        )
    )
    if assessment_id is not None:
        stmt = stmt.where(ComplianceAssessment.id == assessment_id)
    rows = list(db.execute(stmt).all())
    now = utcnow()
    result: list[EvidenceLinkOut] = []
    for link, _control_status, control, assessment, _framework, evidence in rows:
        state = evidence_link_status(link, now)
        if status and state != status:
            continue
        result.append(
            EvidenceLinkOut(
                link_id=link.id,
                assessment_id=assessment.id,
                control_status_id=link.control_status_id,
                control_code=control.control_id,
                evidence_id=link.evidence_id,
                evidence_title=evidence.title if evidence is not None else None,
                verified=link.verified,
                verified_at=link.verified_at,
                verified_by=link.verified_by,
                expires_at=link.expires_at,
                status=state,  # type: ignore[arg-type]
            )
        )
    return result


def evidence_link_view(db: Session, org_id: UUID, link_id: UUID) -> EvidenceLinkOut:
    for row in evidence_links(db, org_id):
        if row.link_id == link_id:
            return row
    raise NotFound("Evidence link")


def verify_evidence_link(
    db: Session,
    org_id: UUID,
    link_id: UUID,
    payload: EvidenceLinkPatch,
    *,
    actor: str | None,
) -> ControlEvidenceLink:
    link = db.get(ControlEvidenceLink, link_id)
    if link is None or link.org_id != org_id:
        raise NotFound("Evidence link")
    if link.evidence_id is not None:
        evidence = db.get(Evidence, link.evidence_id)
        if evidence is None or evidence.org_id != org_id:
            raise NotFound("Evidence")
    link.verified = payload.verified
    link.verified_at = utcnow() if payload.verified else None
    link.verified_by = actor if payload.verified else None
    if payload.expires_at is not None:
        link.expires_at = payload.expires_at
    db.flush()
    return link


def evidence_gaps(db: Session, org_id: UUID, assessment_id: UUID) -> EvidenceGapOut:
    assessment = db.get(ComplianceAssessment, assessment_id)
    if assessment is None or assessment.org_id != org_id:
        raise NotFound("Assessment")
    framework = db.get(ComplianceFramework, assessment.framework_id)
    rows = list(
        db.execute(
            select(ControlEvidenceLink)
            .join(ComplianceControlStatus, ComplianceControlStatus.id == ControlEvidenceLink.control_status_id)
            .where(
                ControlEvidenceLink.org_id == org_id,
                ComplianceControlStatus.assessment_id == assessment.id,
            )
        ).scalars()
    )
    statuses = list(
        db.execute(
            select(ComplianceControlStatus).where(ComplianceControlStatus.assessment_id == assessment.id)
        ).scalars()
    )
    linked_controls = {link.control_status_id for link in rows}
    now = utcnow()
    expired = expiring = unverified = 0
    for link in rows:
        state = evidence_link_status(link, now)
        if state == "expired":
            expired += 1
        elif state == "expiring_soon":
            expiring += 1
        elif state == "unverified":
            unverified += 1
    without_evidence = sum(1 for status in statuses if status.id not in linked_controls)
    controls_expired = len({link.control_status_id for link in rows if evidence_link_status(link, now) == "expired"})
    controls_unverified = len(
        {link.control_status_id for link in rows if evidence_link_status(link, now) == "unverified"}
    )
    return EvidenceGapOut(
        assessment_id=assessment.id,
        framework_code=framework.code if framework else assessment.framework_id.hex,
        controls_without_evidence=without_evidence,
        controls_with_expired_evidence=controls_expired,
        controls_unverified=controls_unverified,
        expired_links=expired,
        expiring_links=expiring,
    )


def intel_summary(db: Session, org_id: UUID) -> ComplianceIntelSummaryOut:
    nis2_rows = list(db.execute(select(NIS2Notification).where(NIS2Notification.org_id == org_id)).scalars())
    now = utcnow()
    nis2_overdue = len(
        [
            row
            for row in nis2_rows
            if row.status != "closed"
            and (
                (row.early_warning_sent_at is None and _aware_required(row.early_warning_due_at) < now)
                or (row.notification_sent_at is None and _aware_required(row.notification_due_at) < now)
                or (row.final_report_sent_at is None and _aware_required(row.final_report_due_at) < now)
            )
        ]
    )
    ropa_rows = list(db.execute(select(ProcessingActivity).where(ProcessingActivity.org_id == org_id)).scalars())
    dpia_rows = list(
        db.execute(
            select(DataProtectionImpactAssessment).where(DataProtectionImpactAssessment.org_id == org_id)
        ).scalars()
    )
    links = list(db.execute(select(ControlEvidenceLink).where(ControlEvidenceLink.org_id == org_id)).scalars())
    states = [evidence_link_status(link, now) for link in links]
    return ComplianceIntelSummaryOut(
        nis2_total=len(nis2_rows),
        nis2_overdue=nis2_overdue,
        ropa_total=len(ropa_rows),
        ropa_active=sum(1 for row in ropa_rows if row.status == "active"),
        ropa_review_overdue=len(
            [row for row in ropa_rows if row.review_due_at is not None and _aware_required(row.review_due_at) < now]
        ),
        dpia_total=len(dpia_rows),
        dpia_approved=sum(1 for row in dpia_rows if row.status == "approved"),
        dpia_expired=len(
            [row for row in dpia_rows if row.expires_at is not None and _aware_required(row.expires_at) <= now]
        ),
        evidence_expired=states.count("expired"),
        evidence_expiring_soon=states.count("expiring_soon"),
    )


def paginate_list(rows: list[Any], total: int, page: int, page_size: int) -> dict[str, Any]:
    from app.core.schemas import paginate

    return paginate(rows, total, page, page_size)
