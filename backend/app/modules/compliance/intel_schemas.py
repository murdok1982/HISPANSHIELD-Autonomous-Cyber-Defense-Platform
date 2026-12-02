"""Contracts for European compliance intelligence (NIS2, RoPA, DPIA, evidence expiry)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from app.core.schemas import ORMModel, StrictModel

LawfulBasis = Literal[
    "consent",
    "contract",
    "legal_obligation",
    "vital_interests",
    "public_task",
    "legitimate_interests",
]
NIS2Stage = Literal["early_warning", "notification", "final_report", "closed"]
RiskLevel = Literal["low", "medium", "high", "critical"]
RopaStatus = Literal["draft", "active", "archived"]


def _bounded_json(value: dict[str, Any], *, name: str) -> dict[str, Any]:
    if len(json.dumps(value, default=str)) > 32_768:
        raise ValueError(f"{name} exceeds 32 KB")
    return value


class NIS2Create(StrictModel):
    incident_id: UUID
    authority: str | None = Field(default=None, max_length=200)
    reference: str | None = Field(default=None, max_length=200)
    notes: str | None = Field(default=None, max_length=4000)
    evidence_refs: list[dict[str, Any]] = Field(default_factory=list, max_length=50)

    @field_validator("evidence_refs")
    @classmethod
    def _bounded_refs(cls, value: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for item in value:
            _bounded_json(item, name="evidence_refs item")
        return value


class NIS2Advance(StrictModel):
    stage: NIS2Stage
    reference: str | None = Field(default=None, max_length=200)
    notes: str | None = Field(default=None, max_length=4000)


class NIS2Out(ORMModel):
    id: UUID
    incident_id: UUID
    status: str
    authority: str | None
    reference: str | None
    detected_at: datetime
    early_warning_due_at: datetime
    notification_due_at: datetime
    final_report_due_at: datetime
    early_warning_sent_at: datetime | None
    notification_sent_at: datetime | None
    final_report_sent_at: datetime | None
    late: bool
    notes: str | None
    evidence_refs: list[dict[str, Any]]
    created_by: str | None
    created_at: datetime
    updated_at: datetime
    early_warning_overdue: bool = False
    notification_overdue: bool = False
    final_report_overdue: bool = False


class NIS2SummaryOut(StrictModel):
    total: int
    by_status: dict[str, int]
    early_warning_overdue: int
    notification_overdue: int
    final_report_overdue: int
    late: int


class RopaCreate(StrictModel):
    name: str = Field(min_length=3, max_length=200)
    purpose: str = Field(min_length=10, max_length=4000)
    lawful_basis: LawfulBasis
    data_categories: list[str] = Field(min_length=1, max_length=30)
    data_subjects: list[str] = Field(min_length=1, max_length=30)
    recipients: list[str] = Field(default_factory=list, max_length=30)
    international_transfers: bool = False
    transfer_safeguards: str | None = Field(default=None, max_length=4000)
    retention_period: str = Field(min_length=1, max_length=200)
    security_measures: list[str] = Field(default_factory=list, max_length=30)
    controller: str = Field(min_length=1, max_length=200)
    dpo: str | None = Field(default=None, max_length=200)
    status: RopaStatus = "draft"
    review_due_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("data_categories", "data_subjects", "recipients", "security_measures")
    @classmethod
    def _clean_list(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = item.strip()
            if not text:
                continue
            if len(text) > 200:
                raise ValueError("List entries must be at most 200 characters")
            if text not in cleaned:
                cleaned.append(text)
        return cleaned

    @field_validator("metadata")
    @classmethod
    def _bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _bounded_json(value, name="metadata")

    @model_validator(mode="after")
    def _transfers(self) -> RopaCreate:
        if self.international_transfers and not (self.transfer_safeguards or "").strip():
            raise ValueError("International transfers require documented safeguards")
        if self.status == "active" and not self.security_measures:
            raise ValueError("Active processing activities require security measures")
        return self


class RopaPatch(StrictModel):
    name: str | None = Field(default=None, min_length=3, max_length=200)
    purpose: str | None = Field(default=None, min_length=10, max_length=4000)
    lawful_basis: LawfulBasis | None = None
    data_categories: list[str] | None = Field(default=None, max_length=30)
    data_subjects: list[str] | None = Field(default=None, max_length=30)
    recipients: list[str] | None = Field(default=None, max_length=30)
    international_transfers: bool | None = None
    transfer_safeguards: str | None = Field(default=None, max_length=4000)
    retention_period: str | None = Field(default=None, min_length=1, max_length=200)
    security_measures: list[str] | None = Field(default=None, max_length=30)
    controller: str | None = Field(default=None, min_length=1, max_length=200)
    dpo: str | None = Field(default=None, max_length=200)
    status: RopaStatus | None = None
    review_due_at: datetime | None = None
    metadata: dict[str, Any] | None = None

    @field_validator("metadata")
    @classmethod
    def _bounded(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        return _bounded_json(value, name="metadata")

    @model_validator(mode="after")
    def _something(self) -> RopaPatch:
        if not self.model_fields_set:
            raise ValueError("At least one field must be provided")
        return self


class RopaOut(ORMModel):
    id: UUID
    name: str
    purpose: str
    lawful_basis: str
    data_categories: list[str]
    data_subjects: list[str]
    recipients: list[str]
    international_transfers: bool
    transfer_safeguards: str | None
    retention_period: str
    security_measures: list[str]
    controller: str
    dpo: str | None
    status: str
    review_due_at: datetime | None
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="metadata_json")
    created_by: str | None
    created_at: datetime
    updated_at: datetime


class DpiaCreate(StrictModel):
    processing_activity_id: UUID | None = None
    title: str = Field(min_length=3, max_length=300)
    description: str = Field(min_length=10, max_length=8000)
    necessity_assessment: str = Field(min_length=10, max_length=8000)
    risks: list[dict[str, Any]] = Field(min_length=1, max_length=50)
    mitigations: list[dict[str, Any]] = Field(min_length=1, max_length=50)
    residual_risk: RiskLevel = "medium"
    residual_risk_score: float = Field(default=50.0, ge=0.0, le=100.0)
    expires_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("risks", "mitigations")
    @classmethod
    def _bounded_items(cls, value: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for item in value:
            _bounded_json(item, name="risk item")
        return value

    @field_validator("metadata")
    @classmethod
    def _bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _bounded_json(value, name="metadata")


class DpiaPatch(StrictModel):
    title: str | None = Field(default=None, min_length=3, max_length=300)
    description: str | None = Field(default=None, min_length=10, max_length=8000)
    necessity_assessment: str | None = Field(default=None, min_length=10, max_length=8000)
    risks: list[dict[str, Any]] | None = Field(default=None, max_length=50)
    mitigations: list[dict[str, Any]] | None = Field(default=None, max_length=50)
    residual_risk: RiskLevel | None = None
    residual_risk_score: float | None = Field(default=None, ge=0.0, le=100.0)
    expires_at: datetime | None = None
    metadata: dict[str, Any] | None = None

    @field_validator("metadata")
    @classmethod
    def _bounded(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        return _bounded_json(value, name="metadata")

    @model_validator(mode="after")
    def _something(self) -> DpiaPatch:
        if not self.model_fields_set:
            raise ValueError("At least one field must be provided")
        return self


class DpiaDecision(StrictModel):
    decision: Literal["in_review", "approved", "rejected"]
    note: str | None = Field(default=None, max_length=4000)
    expires_at: datetime | None = None

    @model_validator(mode="after")
    def _note(self) -> DpiaDecision:
        if self.decision == "rejected" and not (self.note or "").strip():
            raise ValueError("A rejection requires a reason")
        return self


class DpiaOut(ORMModel):
    id: UUID
    processing_activity_id: UUID | None
    title: str
    description: str
    necessity_assessment: str
    risks: list[dict[str, Any]]
    mitigations: list[dict[str, Any]]
    residual_risk: str
    residual_risk_score: float
    status: str
    reviewed_by: str | None
    reviewed_at: datetime | None
    approved_by: str | None
    approved_at: datetime | None
    reject_reason: str | None
    expires_at: datetime | None
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="metadata_json")
    created_by: str | None
    created_at: datetime
    updated_at: datetime
    expired: bool = False


class EvidenceLinkOut(StrictModel):
    link_id: UUID
    assessment_id: UUID
    control_status_id: UUID
    control_code: str
    evidence_id: UUID | None
    evidence_title: str | None
    verified: bool
    verified_at: datetime | None
    verified_by: str | None
    expires_at: datetime | None
    status: Literal["valid", "expiring_soon", "expired", "unverified", "missing"]


class EvidenceLinkPatch(StrictModel):
    verified: bool = True
    expires_at: datetime | None = None


class EvidenceGapOut(StrictModel):
    assessment_id: UUID
    framework_code: str
    controls_without_evidence: int
    controls_with_expired_evidence: int
    controls_unverified: int
    expired_links: int
    expiring_links: int


class ComplianceIntelSummaryOut(StrictModel):
    nis2_total: int
    nis2_overdue: int
    ropa_total: int
    ropa_active: int
    ropa_review_overdue: int
    dpia_total: int
    dpia_approved: int
    dpia_expired: int
    evidence_expired: int
    evidence_expiring_soon: int
