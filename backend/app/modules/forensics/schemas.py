"""Pydantic contracts for digital forensics (cases, evidence, timelines)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from app.core.schemas import ORMModel, StrictModel


class CaseOut(StrictModel):
    id: UUID
    ref: str
    title: str
    description: str | None
    severity: str
    status: str
    priority: int
    detected_at: datetime
    contained_at: datetime | None
    resolved_at: datetime | None
    closed_at: datetime | None
    mitre: list[str]
    evidence_count: int = 0
    alert_count: int = 0


class EvidenceOut(StrictModel):
    id: UUID
    incident_id: UUID | None
    kind: str
    title: str
    description: str | None
    sha256: str
    content_type: str
    size_bytes: int
    collected_by: str | None
    collected_at: datetime
    sealed: bool
    chain_length: int = 0
    has_file: bool = False


class TimelineEntryOut(ORMModel):
    id: UUID
    incident_id: UUID
    at: datetime
    kind: str
    actor: str | None
    summary: str
    detail: dict[str, Any]


class CaseAlertOut(StrictModel):
    id: UUID
    title: str
    severity: str
    status: str
    first_seen: datetime
    last_seen: datetime
    count: int
    mitre: list[str]


class CaseDetailOut(StrictModel):
    case: CaseOut
    timeline: list[TimelineEntryOut]
    evidence: list[EvidenceOut]
    alerts: list[CaseAlertOut]
    legal_hold: bool = False


class HashVerificationOut(StrictModel):
    evidence_id: UUID
    expected_sha256: str
    computed_sha256: str | None
    match: bool
    status: str
    file_size: int | None
    verified_at: datetime
    chain_of_custody: list[dict[str, Any]] = Field(default_factory=list)


class ChainOfCustodyOut(StrictModel):
    evidence_id: UUID
    incident_id: UUID | None
    sha256: str
    sealed: bool
    entries: list[dict[str, Any]]
    last_verified_at: datetime | None


class ExportSummaryOut(StrictModel):
    incident_id: UUID
    filename: str
    size_bytes: int
    sha256: str
    evidence_included: int
    evidence_missing: int
    evidence_errors: int


class LegalHoldCreate(StrictModel):
    scope: Literal["case", "evidence"]
    incident_id: UUID | None = None
    evidence_id: UUID | None = None
    reason: str = Field(min_length=5, max_length=4000)
    authority: str | None = Field(default=None, max_length=200)
    reference: str | None = Field(default=None, max_length=200)
    retain_until: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _target(self) -> LegalHoldCreate:
        if self.scope == "case" and (self.incident_id is None or self.evidence_id is not None):
            raise ValueError("A case hold requires incident_id and forbids evidence_id")
        if self.scope == "evidence" and (self.evidence_id is None or self.incident_id is not None):
            raise ValueError("An evidence hold requires evidence_id and forbids incident_id")
        return self

    @field_validator("metadata")
    @classmethod
    def _bounded_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(value, default=str)) > 16_384:
            raise ValueError("metadata exceeds 16 KB")
        return value


class LegalHoldOut(ORMModel):
    id: UUID
    incident_id: UUID | None
    evidence_id: UUID | None
    scope: str
    status: str
    reason: str
    authority: str | None
    reference: str | None
    retain_until: datetime | None
    placed_by: str | None
    placed_at: datetime
    released_by: str | None
    released_at: datetime | None
    release_reason: str | None
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="metadata_json")


class LegalHoldRelease(StrictModel):
    reason: str = Field(min_length=5, max_length=2000)


class ManifestOut(ORMModel):
    id: UUID
    incident_id: UUID
    manifest: dict[str, Any]
    sha256: str
    signature: str | None
    key_id: str | None
    evidence_count: int
    missing_count: int
    created_by: str | None
    created_at: datetime


class EvidenceDriftOut(StrictModel):
    evidence_id: UUID
    expected_sha256: str
    computed_sha256: str | None
    status: str


class ManifestVerifyOut(StrictModel):
    manifest_id: UUID
    status: str
    manifest_hash_valid: bool
    signature_valid: bool | None
    evidence_matches: bool
    checked_evidence: int
    drift: list[EvidenceDriftOut] = Field(default_factory=list)
    verified_at: datetime


__all__ = [
    "CaseAlertOut",
    "CaseDetailOut",
    "CaseOut",
    "ChainOfCustodyOut",
    "EvidenceDriftOut",
    "EvidenceOut",
    "ExportSummaryOut",
    "LegalHoldCreate",
    "LegalHoldOut",
    "LegalHoldRelease",
    "ManifestOut",
    "ManifestVerifyOut",
    "HashVerificationOut",
    "TimelineEntryOut",
]
