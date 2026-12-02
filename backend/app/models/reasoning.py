"""Evidence reasoning: claims, provenance-backed evidence and citation grading.

The model forces every material conclusion to be an explicit claim that can be
traced to evidence. Claim types mirror the product contract: verified fact,
observed evidence, inference, hypothesis, unknown and contradiction. A fact can
only be accepted by a reviewer other than its author when at least one valid
supporting citation exists.
"""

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

from app.core.db import Base, TimestampMixin, UUIDPrimaryKeyMixin, utcnow

CLAIM_TYPES = ("fact", "observed", "inference", "hypothesis", "unknown", "contradiction")
CLAIM_STATUSES = ("draft", "in_review", "accepted", "rejected", "needs_review")
LINK_RELATIONS = ("supports", "refutes", "context")


class ReasoningClaim(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "reasoning_claims"
    __table_args__ = (
        Index("ix_reasoning_claims_org_status", "org_id", "status"),
        Index("ix_reasoning_claims_org_subject", "org_id", "subject_key"),
        Index("ix_reasoning_claims_incident", "org_id", "incident_id"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    subject_key: Mapped[str] = mapped_column(String(240), nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    claim_type: Mapped[str] = mapped_column(String(20), default="unknown", nullable=False)
    polarity: Mapped[str] = mapped_column(String(10), default="asserts", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reviewed_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSONB, default=dict, nullable=False)


class ReasoningEvidence(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "reasoning_evidence"
    __table_args__ = (
        Index("ix_reasoning_evidence_org_kind", "org_id", "kind"),
        Index("ix_reasoning_evidence_org_hash", "org_id", "content_hash"),
        Index("ix_reasoning_evidence_incident", "org_id", "incident_id"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    source_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    untrusted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSONB, default=dict, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)


class ClaimEvidenceLink(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "claim_evidence_links"
    __table_args__ = (
        UniqueConstraint("claim_id", "evidence_id", "relation", name="uq_claim_evidence_relation"),
        Index("ix_claim_links_org_claim", "org_id", "claim_id"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    claim_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("reasoning_claims.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("reasoning_evidence.id", ondelete="CASCADE"), nullable=False
    )
    relation: Mapped[str] = mapped_column(String(20), nullable=False)
    strength: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    citation_valid: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


__all__ = [
    "CLAIM_STATUSES",
    "CLAIM_TYPES",
    "LINK_RELATIONS",
    "ClaimEvidenceLink",
    "ReasoningClaim",
    "ReasoningEvidence",
]
