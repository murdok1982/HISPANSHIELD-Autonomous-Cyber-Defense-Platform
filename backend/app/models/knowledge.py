"""Temporal cyber knowledge graph stored in PostgreSQL.

The graph is deliberately modelled with two typed tables instead of introducing
a graph database: entities and temporal relationships. Every relationship is
versioned through its validity window, so historical questions ("what was
connected on date X") can be answered without mutating evidence. Conflicts are
represented with an explicit ``polarity`` (``asserts`` / ``denies``) and
detected deterministically instead of being inferred by an LLM.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, TimestampMixin, UUIDPrimaryKeyMixin, utcnow


class KnowledgeEntity(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A resolved entity in the cyber knowledge graph.

    ``entity_key`` is the stable, source-independent identifier (for example
    ``asset:<uuid>`` or ``cve:CVE-2024-1234``). A tenant can never see another
    tenant's entity: every query filters ``org_id``.
    """

    __tablename__ = "kg_entities"
    __table_args__ = (
        UniqueConstraint("org_id", "entity_type", "entity_key", name="uq_kg_entities_org_type_key"),
        Index("ix_kg_entities_org_type", "org_id", "entity_type"),
        Index("ix_kg_entities_org_label", "org_id", "label"),
        Index("ix_kg_entities_validity", "org_id", "valid_from", "valid_to"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    entity_key: Mapped[str] = mapped_column(String(240), nullable=False)
    label: Mapped[str] = mapped_column(String(300), nullable=False)
    properties: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)


class KnowledgeEntityRevision(UUIDPrimaryKeyMixin, Base):
    """Immutable snapshot of an entity before a material attribute change."""

    __tablename__ = "kg_entity_revisions"
    __table_args__ = (
        UniqueConstraint("entity_id", "revision", name="uq_kg_revision_entity_number"),
        Index("ix_kg_revisions_org", "org_id", "entity_id"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    entity_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("kg_entities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    label: Mapped[str] = mapped_column(String(300), nullable=False)
    properties: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    superseded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)


class KnowledgeEntityAlias(UUIDPrimaryKeyMixin, Base):
    """Traceable entity-resolution alias created by an explicit merge."""

    __tablename__ = "kg_entity_aliases"
    __table_args__ = (
        UniqueConstraint("org_id", "alias_type", "alias_value", name="uq_kg_alias_org_type_value"),
        Index("ix_kg_aliases_entity", "entity_id"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    entity_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("kg_entities.id", ondelete="CASCADE"), nullable=False
    )
    alias_type: Mapped[str] = mapped_column(String(40), nullable=False)
    alias_value: Mapped[str] = mapped_column(String(240), nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class KnowledgeRelationship(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Temporal, versioned relationship between two entities.

    Only one row per ``(org, source, relation, target, polarity)`` can be active
    (``valid_to IS NULL``) at a time. Re-observing the same claim refreshes
    ``last_seen``; a material change closes the previous version and writes a
    new row with ``version = previous.version + 1`` and ``supersedes_id``.
    """

    __tablename__ = "kg_relationships"
    __table_args__ = (
        Index("ix_kg_rel_org_source", "org_id", "source_entity_id"),
        Index("ix_kg_rel_org_target", "org_id", "target_entity_id"),
        Index("ix_kg_rel_org_type", "org_id", "relation_type"),
        Index("ix_kg_rel_validity", "org_id", "valid_from", "valid_to"),
        Index(
            "uq_kg_rel_active",
            "org_id",
            "source_entity_id",
            "relation_type",
            "target_entity_id",
            "polarity",
            unique=True,
            postgresql_where=text("valid_to IS NULL"),
        ),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_entity_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("kg_entities.id", ondelete="CASCADE"), nullable=False
    )
    target_entity_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("kg_entities.id", ondelete="CASCADE"), nullable=False
    )
    relation_type: Mapped[str] = mapped_column(String(40), nullable=False)
    polarity: Mapped[str] = mapped_column(String(10), default="asserts", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    properties: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    evidence_refs: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    supersedes_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("kg_relationships.id", ondelete="SET NULL"), nullable=True
    )
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)


__all__ = [
    "KnowledgeEntity",
    "KnowledgeEntityAlias",
    "KnowledgeEntityRevision",
    "KnowledgeRelationship",
]
