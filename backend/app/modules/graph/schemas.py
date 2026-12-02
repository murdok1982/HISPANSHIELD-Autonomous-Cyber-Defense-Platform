"""Contracts for the temporal cyber knowledge graph."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal, cast
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from app.core.schemas import ORMModel, StrictModel

EntityType = Literal[
    "asset",
    "user",
    "vulnerability",
    "indicator",
    "threat_actor",
    "campaign",
    "event",
    "alert",
    "incident",
    "technique",
    "software",
    "cloud_resource",
    "iot_device",
    "ot_device",
    "organization",
]

RelationType = Literal[
    "AFFECTS",
    "EXPOSES",
    "CONNECTS_TO",
    "ASSOCIATED_WITH",
    "OBSERVED_ON",
    "EXPLOITED_BY",
    "INDICATES",
    "BELONGS_TO",
    "MITIGATED_BY",
    "DEPENDS_ON",
]

Polarity = Literal["asserts", "denies"]

ENTITY_TYPES: tuple[str, ...] = (
    "asset",
    "user",
    "vulnerability",
    "indicator",
    "threat_actor",
    "campaign",
    "event",
    "alert",
    "incident",
    "technique",
    "software",
    "cloud_resource",
    "iot_device",
    "ot_device",
    "organization",
)

RELATION_TYPES: tuple[str, ...] = (
    "AFFECTS",
    "EXPOSES",
    "CONNECTS_TO",
    "ASSOCIATED_WITH",
    "OBSERVED_ON",
    "EXPLOITED_BY",
    "INDICATES",
    "BELONGS_TO",
    "MITIGATED_BY",
    "DEPENDS_ON",
)

KEY_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,239}$"

MAX_JSON_CHARS = 16_384


def _ensure_aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _bounded_json(value: dict[str, Any], *, name: str) -> dict[str, Any]:
    import json

    if not isinstance(value, dict):
        raise ValueError(f"{name} must be an object")
    if len(value) > 80:
        raise ValueError(f"{name} has too many keys")
    encoded = json.dumps(value, default=str)
    if len(encoded) > MAX_JSON_CHARS:
        raise ValueError(f"{name} exceeds {MAX_JSON_CHARS} bytes")
    return value


def _bounded_evidence_refs(value: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if len(value) > 50:
        raise ValueError("At most 50 evidence references are allowed")
    for item in value:
        _bounded_json(item, name="evidence_refs item")
    return value


class EntityCreate(StrictModel):
    entity_type: EntityType
    entity_key: str = Field(min_length=3, max_length=240, pattern=KEY_PATTERN)
    label: str = Field(min_length=1, max_length=300)
    properties: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    provenance: dict[str, Any] = Field(default_factory=dict)
    valid_from: datetime | None = None
    valid_to: datetime | None = None

    @field_validator("properties", "provenance")
    @classmethod
    def _bounded(cls, value: dict[str, Any], info) -> dict[str, Any]:  # type: ignore[no-untyped-def]
        return _bounded_json(value, name=info.field_name or "field")

    @field_validator("valid_from", "valid_to")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        return _ensure_aware(value)

    @model_validator(mode="after")
    def _window(self) -> EntityCreate:
        if self.valid_from and self.valid_to and self.valid_to <= self.valid_from:
            raise ValueError("valid_to must be after valid_from")
        return self


class EntityPatch(StrictModel):
    label: str | None = Field(default=None, min_length=1, max_length=300)
    properties: dict[str, Any] | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    provenance: dict[str, Any] | None = None
    valid_to: datetime | None = None

    @field_validator("properties", "provenance")
    @classmethod
    def _bounded(cls, value: dict[str, Any] | None, info) -> dict[str, Any] | None:  # type: ignore[no-untyped-def]
        if value is None:
            return None
        return _bounded_json(value, name=info.field_name or "field")

    @field_validator("valid_to")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        return _ensure_aware(value)


class EntityOut(ORMModel):
    id: UUID
    entity_type: str
    entity_key: str
    label: str
    properties: dict[str, Any]
    confidence: float
    provenance: dict[str, Any]
    revision: int
    first_seen: datetime
    last_seen: datetime
    valid_from: datetime
    valid_to: datetime | None


class RevisionOut(ORMModel):
    revision: int
    label: str
    properties: dict[str, Any]
    confidence: float
    superseded_at: datetime
    created_by: str | None


class AliasOut(ORMModel):
    alias_type: str
    alias_value: str
    evidence: dict[str, Any]
    created_by: str | None
    created_at: datetime


class RelationshipCreate(StrictModel):
    source_entity_id: UUID
    target_entity_id: UUID
    relation_type: RelationType
    polarity: Polarity = "asserts"
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    provenance: dict[str, Any] = Field(default_factory=dict)
    properties: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: list[dict[str, Any]] = Field(default_factory=list)
    note: str | None = Field(default=None, max_length=2000)
    valid_from: datetime | None = None
    valid_to: datetime | None = None

    @field_validator("provenance", "properties")
    @classmethod
    def _bounded(cls, value: dict[str, Any], info) -> dict[str, Any]:  # type: ignore[no-untyped-def]
        return _bounded_json(value, name=info.field_name or "field")

    @field_validator("evidence_refs")
    @classmethod
    def _bounded_refs(cls, value: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return _bounded_evidence_refs(value)

    @field_validator("valid_from", "valid_to")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        return _ensure_aware(value)

    @model_validator(mode="after")
    def _distinct_and_window(self) -> RelationshipCreate:
        if self.source_entity_id == self.target_entity_id:
            raise ValueError("A relationship cannot link an entity to itself")
        if self.valid_from and self.valid_to and self.valid_to <= self.valid_from:
            raise ValueError("valid_to must be after valid_from")
        return self


class RelationshipOut(ORMModel):
    id: UUID
    source_entity_id: UUID
    target_entity_id: UUID
    relation_type: str
    polarity: str
    confidence: float
    provenance: dict[str, Any]
    properties: dict[str, Any]
    evidence_refs: list[dict[str, Any]]
    version: int
    supersedes_id: UUID | None
    first_seen: datetime
    last_seen: datetime
    valid_from: datetime
    valid_to: datetime | None
    note: str | None


class RelationshipPatch(StrictModel):
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    properties: dict[str, Any] | None = None
    evidence_refs: list[dict[str, Any]] | None = None
    note: str | None = Field(default=None, max_length=2000)
    valid_to: datetime | None = None

    @field_validator("properties")
    @classmethod
    def _bounded(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        return _bounded_json(value, name="properties")

    @field_validator("evidence_refs")
    @classmethod
    def _bounded_refs(cls, value: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
        if value is None:
            return None
        return _bounded_evidence_refs(value)

    @field_validator("valid_to")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        return _ensure_aware(value)


class EntityDetailOut(EntityOut):
    aliases: list[AliasOut] = Field(default_factory=list)
    revisions: list[RevisionOut] = Field(default_factory=list)
    relationships: list[RelationshipOut] = Field(default_factory=list)


class TraversalRequest(StrictModel):
    entity_id: UUID
    depth: int = Field(default=2, ge=1, le=4)
    direction: Literal["out", "in", "both"] = "both"
    relation_types: list[RelationType] = Field(default_factory=list, max_length=len(RELATION_TYPES))
    min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    as_of: datetime | None = None
    max_nodes: int = Field(default=200, ge=1, le=500)

    @field_validator("as_of")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        return _ensure_aware(value)


class TraversalEdge(StrictModel):
    id: UUID
    source_entity_id: UUID
    target_entity_id: UUID
    relation_type: str
    polarity: str
    confidence: float
    depth: int


class TraversalResponse(StrictModel):
    root: EntityOut
    nodes: list[EntityOut]
    edges: list[TraversalEdge]
    truncated: bool
    as_of: datetime


ProjectionSource = Literal["assets", "vulnerabilities", "incidents", "indicators"]


class ProjectionRequest(StrictModel):
    sources: list[ProjectionSource] = Field(
        default_factory=lambda: cast(list[ProjectionSource], ["assets", "vulnerabilities", "incidents", "indicators"]),
        max_length=4,
    )
    limit: int = Field(default=1000, ge=1, le=5000)


class ProjectionResult(StrictModel):
    entities_created: int
    entities_updated: int
    relationships_created: int
    relationships_updated: int
    skipped: int
    per_source: dict[str, int]


class MergeRequest(StrictModel):
    source_entity_id: UUID
    target_entity_id: UUID
    alias_type: str = Field(default="merged_key", min_length=1, max_length=40)
    alias_value: str = Field(min_length=1, max_length=240)
    evidence: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(min_length=5, max_length=1000)

    @field_validator("evidence")
    @classmethod
    def _bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _bounded_json(value, name="evidence")


class ContradictionOut(StrictModel):
    source_entity_id: UUID
    target_entity_id: UUID
    relation_type: str
    assert_relationship_id: UUID
    deny_relationship_id: UUID
    assert_confidence: float
    deny_confidence: float
    overlap_from: datetime
    overlap_to: datetime | None


class GraphStatsOut(StrictModel):
    entities: int
    relationships_active: int
    relationships_total: int
    by_entity_type: dict[str, int]
    by_relation_type: dict[str, int]
    without_evidence: int
    low_confidence: int
    contradictions: int
    stale_entities: int


class AttackPathOut(StrictModel):
    start_entity_id: UUID
    target_entity_id: UUID
    target_label: str
    depth: int
    node_ids: list[UUID]
    relation_types: list[str]
    min_confidence: float
