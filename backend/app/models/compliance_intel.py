"""European compliance intelligence: NIS2 tracking, RoPA/DPIA and evidence expiry."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, TimestampMixin, UUIDPrimaryKeyMixin

NIS2_STAGES = ("draft", "early_warning", "notification", "final_report", "closed")
ROPA_STATUSES = ("draft", "active", "archived")
DPIA_STATUSES = ("draft", "in_review", "approved", "rejected")
RISK_LEVELS = ("low", "medium", "high", "critical")


class NIS2Notification(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "nis2_notifications"
    __table_args__ = (
        UniqueConstraint("org_id", "incident_id", name="uq_nis2_org_incident"),
        Index("ix_nis2_org_status", "org_id", "status"),
        Index("ix_nis2_org_due", "org_id", "notification_due_at"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)
    authority: Mapped[str | None] = mapped_column(String(200), nullable=True)
    reference: Mapped[str | None] = mapped_column(String(200), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    early_warning_due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    notification_due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    final_report_due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    early_warning_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    notification_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    final_report_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    late: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_refs: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)


class ProcessingActivity(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "processing_activities"
    __table_args__ = (
        UniqueConstraint("org_id", "name", name="uq_ropa_org_name"),
        Index("ix_ropa_org_status", "org_id", "status"),
        Index("ix_ropa_org_review", "org_id", "review_due_at"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    purpose: Mapped[str] = mapped_column(Text, nullable=False)
    lawful_basis: Mapped[str] = mapped_column(String(40), nullable=False)
    data_categories: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    data_subjects: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    recipients: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    international_transfers: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    transfer_safeguards: Mapped[str | None] = mapped_column(Text, nullable=True)
    retention_period: Mapped[str] = mapped_column(String(200), nullable=False)
    security_measures: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    controller: Mapped[str] = mapped_column(String(200), nullable=False)
    dpo: Mapped[str | None] = mapped_column(String(200), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)
    review_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSONB, default=dict, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)


class DataProtectionImpactAssessment(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "dpia_assessments"
    __table_args__ = (
        Index("ix_dpia_org_status", "org_id", "status"),
        Index("ix_dpia_org_processing", "org_id", "processing_activity_id"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    processing_activity_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("processing_activities.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    necessity_assessment: Mapped[str] = mapped_column(Text, nullable=False)
    risks: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, nullable=False)
    mitigations: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, nullable=False)
    residual_risk: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    residual_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)
    reviewed_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reject_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSONB, default=dict, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)


__all__ = [
    "DPIA_STATUSES",
    "NIS2_STAGES",
    "RISK_LEVELS",
    "ROPA_STATUSES",
    "DataProtectionImpactAssessment",
    "NIS2Notification",
    "ProcessingActivity",
]
