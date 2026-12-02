"""Contracts for the detection laboratory."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from app.core.schemas import ORMModel, StrictModel

DatasetKind = Literal["backtest", "validation", "synthetic"]
VersionStatus = Literal["draft", "testing", "approved", "rejected", "retired"]
Label = Literal["malicious", "benign", "unknown"]

MAX_DATASET_EVENTS = 10_000
MAX_LABELS = 10_000


class DatasetCreate(StrictModel):
    name: str = Field(min_length=3, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    kind: DatasetKind = "backtest"
    event_ids: list[int] = Field(min_length=1, max_length=MAX_DATASET_EVENTS)
    labels: dict[str, Label] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_ids")
    @classmethod
    def _unique_ids(cls, value: list[int]) -> list[int]:
        if any(item <= 0 for item in value):
            raise ValueError("event_ids must be positive")
        if len(set(value)) != len(value):
            raise ValueError("event_ids must be unique")
        return value

    @field_validator("metadata")
    @classmethod
    def _bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(value, default=str)) > 16_384:
            raise ValueError("metadata exceeds 16 KB")
        return value

    @model_validator(mode="after")
    def _labels_belong_to_dataset(self) -> DatasetCreate:
        if len(self.labels) > MAX_LABELS:
            raise ValueError("Too many labels")
        allowed = {str(item) for item in self.event_ids}
        unknown = [key for key in self.labels if key not in allowed]
        if unknown:
            raise ValueError(f"Labels reference events outside the dataset: {unknown[:5]}")
        return self


class DatasetSummaryOut(StrictModel):
    id: UUID
    name: str
    description: str | None
    kind: str
    event_count: int
    label_counts: dict[str, int]
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_by: str | None
    created_at: datetime


class DatasetDetailOut(DatasetSummaryOut):
    event_ids: list[int]
    labels: dict[str, str]


class VersionCreate(StrictModel):
    notes: str | None = Field(default=None, max_length=2000)


class VersionOut(ORMModel):
    id: UUID
    rule_id: UUID
    version: int
    definition: dict[str, Any]
    status: str
    notes: str | None
    backtest_id: UUID | None
    created_by: str | None
    created_at: datetime
    approved_by: str | None
    approved_at: datetime | None


class BacktestRequest(StrictModel):
    rule_id: UUID
    dataset_id: UUID
    definition: dict[str, Any] | None = None
    rule_version_id: UUID | None = None
    apply_threshold: bool = True

    @field_validator("definition")
    @classmethod
    def _bounded(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        if len(json.dumps(value, default=str)) > 32_768:
            raise ValueError("definition exceeds 32 KB")
        return value


class BacktestOut(ORMModel):
    id: UUID
    rule_id: UUID
    rule_version_id: UUID | None
    dataset_id: UUID
    definition_hash: str
    status: str
    samples: int
    labelled_samples: int
    confusion: dict[str, int]
    metrics: dict[str, float]
    matched_event_ids: list[int]
    duration_ms: float
    error: str | None
    created_by: str | None
    created_at: datetime


class ApproveRequest(StrictModel):
    backtest_id: UUID
    min_precision: float = Field(default=0.7, ge=0.0, le=1.0)
    min_recall: float = Field(default=0.6, ge=0.0, le=1.0)
    note: str | None = Field(default=None, max_length=2000)


class RejectRequest(StrictModel):
    note: str = Field(min_length=3, max_length=2000)


class PromoteRequest(StrictModel):
    version_id: UUID
    note: str | None = Field(default=None, max_length=2000)


class LabSummaryOut(StrictModel):
    datasets: int
    backtests: int
    versions: int
    versions_by_status: dict[str, int]
    approved_precision: float
    approved_recall: float
    latest_backtest_status: str | None
