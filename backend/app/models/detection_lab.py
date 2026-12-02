"""Detection laboratory: labelled datasets, backtests, version approval and promotion."""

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
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, TimestampMixin, UUIDPrimaryKeyMixin, utcnow

DATASET_KINDS = ("backtest", "validation", "synthetic")
VERSION_STATUSES = ("draft", "testing", "approved", "rejected", "retired")
BACKTEST_STATUSES = ("passed", "failed", "invalid")


class DetectionDataset(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "detection_datasets"
    __table_args__ = (
        UniqueConstraint("org_id", "name", name="uq_detection_dataset_org_name"),
        Index("ix_detection_datasets_org_kind", "org_id", "kind"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    kind: Mapped[str] = mapped_column(String(20), default="backtest", nullable=False)
    event_ids: Mapped[list[int]] = mapped_column(JSONB, default=list, nullable=False)
    labels: Mapped[dict[str, str]] = mapped_column(JSONB, default=dict, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSONB, default=dict, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)


class DetectionRuleVersion(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "detection_rule_versions"
    __table_args__ = (
        UniqueConstraint("rule_id", "version", name="uq_detection_version_rule_number"),
        Index("ix_detection_versions_org_rule", "org_id", "rule_id"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    backtest_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("detection_backtests.id", ondelete="SET NULL"), nullable=True
    )
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    approved_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DetectionBacktest(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "detection_backtests"
    __table_args__ = (
        Index("ix_detection_backtests_org_rule", "org_id", "rule_id"),
        Index("ix_detection_backtests_org_created", "org_id", "created_at"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_version_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("detection_rule_versions.id", ondelete="SET NULL"), nullable=True
    )
    dataset_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("detection_datasets.id", ondelete="CASCADE"), nullable=False
    )
    definition_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="passed", nullable=False)
    samples: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    labelled_samples: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    confusion: Mapped[dict[str, int]] = mapped_column(JSONB, default=dict, nullable=False)
    metrics: Mapped[dict[str, float]] = mapped_column(JSONB, default=dict, nullable=False)
    matched_event_ids: Mapped[list[int]] = mapped_column(JSONB, default=list, nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


__all__ = [
    "BACKTEST_STATUSES",
    "DATASET_KINDS",
    "VERSION_STATUSES",
    "DetectionBacktest",
    "DetectionDataset",
    "DetectionRuleVersion",
]
