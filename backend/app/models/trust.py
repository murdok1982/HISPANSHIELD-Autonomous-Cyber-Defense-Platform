"""Trust layer models: external anchors for signed audit checkpoints."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, TimestampMixin, UUIDPrimaryKeyMixin, utcnow

ANCHOR_TYPES = ("file", "worm", "http", "ledger", "manual")
ANCHOR_STATUSES = ("recorded", "verified", "mismatch", "failed")


class AuditCheckpointAnchor(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Evidence that a signed checkpoint was exported to an external system.

    HISPANSHIELD cannot inspect the external store, so the anchor records the
    exact exported payload hash and a verifiable local binding. Verification
    proves the bound checkpoint is genuine; whether the external copy still
    exists is an operational control that must be audited separately.
    """

    __tablename__ = "audit_checkpoint_anchors"
    __table_args__ = (
        UniqueConstraint("checkpoint_id", "external_id", name="uq_anchor_checkpoint_external"),
        Index("ix_audit_anchors_org_created", "org_id", "created_at"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    checkpoint_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("audit_checkpoints.id", ondelete="CASCADE"), nullable=False, index=True
    )
    anchor_type: Mapped[str] = mapped_column(String(20), nullable=False)
    external_id: Mapped[str] = mapped_column(String(300), nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="recorded", nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    anchored_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    anchored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSONB, default=dict, nullable=False)


__all__ = ["ANCHOR_STATUSES", "ANCHOR_TYPES", "AuditCheckpointAnchor"]
