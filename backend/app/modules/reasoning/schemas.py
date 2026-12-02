"""Contracts for the evidence reasoning engine."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import AliasChoices, Field, field_validator, model_validator

from app.core.schemas import ORMModel, StrictModel

ClaimType = Literal["fact", "observed", "inference", "hypothesis", "unknown", "contradiction"]
ClaimStatus = Literal["draft", "in_review", "accepted", "rejected", "needs_review"]
Polarity = Literal["asserts", "denies"]
LinkRelation = Literal["supports", "refutes", "context"]
EvidenceKind = Literal[
    "event",
    "alert",
    "asset",
    "vulnerability",
    "indicator",
    "incident",
    "document",
    "external",
    "forensic",
]
ReviewDecision = Literal["in_review", "accepted", "rejected", "needs_review"]

SUBJECT_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,239}$"
HASH_RE = re.compile(r"^[a-f0-9]{64}$")
MAX_JSON_CHARS = 16_384


def _ensure_aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _bounded_json(value: dict[str, Any], *, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be an object")
    if len(value) > 80:
        raise ValueError(f"{name} has too many keys")
    if len(json.dumps(value, default=str)) > MAX_JSON_CHARS:
        raise ValueError(f"{name} exceeds {MAX_JSON_CHARS} bytes")
    return value


def validate_source_ref(kind: str, source_ref: str) -> str:
    value = source_ref.strip()
    if not value or len(value) > 500:
        raise ValueError("source_ref must be 1-500 characters")
    if "\x00" in value or "\r" in value or "\n" in value:
        raise ValueError("source_ref must not contain control characters")
    if kind in {"external", "document"}:
        parts = urlsplit(value)
        if parts.scheme not in {"https", "http"}:
            raise ValueError("External citations must be http(s) URLs")
        if kind == "external" and parts.scheme != "https":
            raise ValueError("External citations must use HTTPS")
        if not parts.hostname or parts.username or parts.password:
            raise ValueError("External citation URL is invalid")
    return value


class ClaimCreate(StrictModel):
    incident_id: UUID | None = None
    subject_key: str = Field(min_length=1, max_length=240, pattern=SUBJECT_PATTERN)
    statement: str = Field(min_length=3, max_length=4000)
    claim_type: ClaimType = "unknown"
    polarity: Polarity = "asserts"
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("statement")
    @classmethod
    def _statement(cls, value: str) -> str:
        cleaned = value.strip()
        if "\x00" in cleaned:
            raise ValueError("statement must not contain null bytes")
        return cleaned

    @field_validator("metadata")
    @classmethod
    def _metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _bounded_json(value, name="metadata")


class ClaimPatch(StrictModel):
    statement: str | None = Field(default=None, min_length=3, max_length=4000)
    claim_type: ClaimType | None = None
    polarity: Polarity | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    metadata: dict[str, Any] | None = None

    @field_validator("metadata")
    @classmethod
    def _metadata(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        return _bounded_json(value, name="metadata")


class ClaimReview(StrictModel):
    decision: ReviewDecision
    note: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def _note_for_rejection(self) -> ClaimReview:
        if self.decision in {"rejected", "needs_review"} and not (self.note or "").strip():
            raise ValueError("A note is required for rejected or needs_review decisions")
        return self


class EvidenceCreate(StrictModel):
    incident_id: UUID | None = None
    kind: EvidenceKind
    title: str = Field(min_length=1, max_length=300)
    source_ref: str = Field(min_length=1, max_length=500)
    content_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    observed_at: datetime | None = None
    provenance: dict[str, Any] = Field(default_factory=dict)
    untrusted: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_ref")
    @classmethod
    def _source_ref(cls, value: str, info) -> str:  # type: ignore[no-untyped-def]
        kind = info.data.get("kind")
        if kind is None:
            return value
        return validate_source_ref(kind, value)

    @field_validator("provenance", "metadata")
    @classmethod
    def _bounded(cls, value: dict[str, Any], info) -> dict[str, Any]:  # type: ignore[no-untyped-def]
        return _bounded_json(value, name=info.field_name or "field")

    @field_validator("observed_at")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        return _ensure_aware(value)

    @model_validator(mode="after")
    def _hash_required_for_documents(self) -> EvidenceCreate:
        if self.kind in {"document", "external", "forensic"} and not self.content_hash:
            raise ValueError(f"{self.kind} evidence requires a SHA-256 content hash")
        return self


class EvidenceOut(ORMModel):
    id: UUID
    incident_id: UUID | None
    kind: str
    title: str
    source_ref: str
    content_hash: str | None
    observed_at: datetime
    provenance: dict[str, Any]
    untrusted: bool
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias=AliasChoices("metadata_json", "metadata"))
    created_by: str | None
    created_at: datetime


class LinkCreate(StrictModel):
    evidence_id: UUID
    relation: LinkRelation = "supports"
    strength: float = Field(default=0.5, ge=0.0, le=1.0)
    notes: str | None = Field(default=None, max_length=2000)


class LinkOut(ORMModel):
    id: UUID
    evidence_id: UUID
    relation: str
    strength: float
    citation_valid: bool
    notes: str | None
    created_by: str | None
    created_at: datetime
    evidence: EvidenceOut | None = None


class ClaimOut(ORMModel):
    id: UUID
    incident_id: UUID | None
    subject_key: str
    statement: str
    claim_type: str
    polarity: str
    confidence: float
    status: str
    created_by: str | None
    reviewed_by: str | None
    reviewed_at: datetime | None
    review_note: str | None
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias=AliasChoices("metadata_json", "metadata"))
    created_at: datetime
    updated_at: datetime


class GroundingOut(StrictModel):
    claim_id: UUID
    claim_type: str
    status: str
    verdict: Literal["supported", "contradicted", "unsupported", "unknown"]
    support_count: int
    refute_count: int
    context_count: int
    valid_citations: int
    invalid_citations: int
    source_diversity: int
    grounded: bool
    reasons: list[str] = Field(default_factory=list)


class ClaimDetailOut(ClaimOut):
    links: list[LinkOut] = Field(default_factory=list)
    grounding: GroundingOut


class ContradictionOut(StrictModel):
    subject_key: str
    assert_claim_id: UUID
    deny_claim_id: UUID
    assert_statement: str
    deny_statement: str
    assert_status: str
    deny_status: str
    incident_id: UUID | None


class CitationIssueOut(StrictModel):
    link_id: UUID
    claim_id: UUID
    evidence_id: UUID
    issue: str
    source_ref: str


class CitationValidationOut(StrictModel):
    checked: int
    valid: int
    invalid: int
    issues: list[CitationIssueOut] = Field(default_factory=list)


class ReasoningSummaryOut(StrictModel):
    claims_total: int
    claims_accepted: int
    claims_draft: int
    claims_needs_review: int
    facts_without_evidence: int
    evidence_total: int
    contradictions: int
    invalid_citations: int
    by_claim_type: dict[str, int]
