"""Contracts for the durable agent runtime."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from app.core.schemas import ORMModel, StrictModel

HandlerName = Literal[
    "inventory_snapshot",
    "threat_indicators",
    "open_incidents",
    "exposed_assets",
    "reasoning_summary",
    "graph_summary",
    "evidence_inventory",
]
StepKind = Literal["plan", "tool", "llm", "checkpoint", "verification", "note"]
ExecutionStatus = Literal[
    "queued",
    "running",
    "paused",
    "completed",
    "failed",
    "cancelled",
    "dead_letter",
]

STEP_KEY_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$"
MAX_JSON_CHARS = 16_384


def _bounded_json(value: dict[str, Any], *, name: str) -> dict[str, Any]:
    if len(value) > 80:
        raise ValueError(f"{name} has too many keys")
    if len(json.dumps(value, default=str)) > MAX_JSON_CHARS:
        raise ValueError(f"{name} exceeds {MAX_JSON_CHARS} bytes")
    return value


class Budget(StrictModel):
    max_steps: int = Field(default=20, ge=1, le=100)
    max_tool_calls: int = Field(default=20, ge=0, le=200)
    max_seconds: int = Field(default=300, ge=1, le=3600)
    max_tokens: int = Field(default=20000, ge=0, le=200_000)

    def merged(self, other: Budget | None) -> Budget:
        if other is None:
            return self
        return Budget(
            max_steps=max(self.max_steps, other.max_steps),
            max_tool_calls=max(self.max_tool_calls, other.max_tool_calls),
            max_seconds=max(self.max_seconds, other.max_seconds),
            max_tokens=max(self.max_tokens, other.max_tokens),
        )


class PlanStep(StrictModel):
    key: str = Field(min_length=1, max_length=80, pattern=STEP_KEY_PATTERN)
    kind: StepKind = "tool"
    handler: HandlerName
    input: dict[str, Any] = Field(default_factory=dict)
    note: str | None = Field(default=None, max_length=1000)

    @field_validator("input")
    @classmethod
    def _bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _bounded_json(value, name="input")


class ExecutionCreate(StrictModel):
    agent_id: UUID
    objective: str = Field(min_length=3, max_length=4000)
    autonomy_level: Literal["A0", "A1"] = "A1"
    plan: list[PlanStep] = Field(min_length=1, max_length=50)
    input: dict[str, Any] = Field(default_factory=dict)
    budget: Budget = Field(default_factory=Budget)
    max_attempts: int = Field(default=3, ge=1, le=5)
    parent_execution_id: UUID | None = None

    @field_validator("objective")
    @classmethod
    def _objective(cls, value: str) -> str:
        cleaned = value.strip()
        if "\x00" in cleaned:
            raise ValueError("objective must not contain null bytes")
        return cleaned

    @field_validator("input")
    @classmethod
    def _bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _bounded_json(value, name="input")

    @model_validator(mode="after")
    def _unique_step_keys(self) -> ExecutionCreate:
        keys = [step.key for step in self.plan]
        if len(keys) != len(set(keys)):
            raise ValueError("Plan step keys must be unique")
        return self


class ResumeRequest(StrictModel):
    budget: Budget | None = None


class RunRequest(StrictModel):
    max_steps: int = Field(default=20, ge=1, le=100)


class ExecutionOut(ORMModel):
    id: UUID
    agent_id: UUID
    parent_execution_id: UUID | None
    objective: str
    status: str
    autonomy_level: str
    plan: list[dict[str, Any]]
    input: dict[str, Any]
    output: dict[str, Any]
    budget: dict[str, Any]
    usage: dict[str, Any]
    checkpoint: dict[str, Any]
    checkpoint_step: int
    attempts: int
    max_attempts: int
    available_at: datetime
    lease_owner: str | None
    lease_expires_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    created_by: str | None
    created_at: datetime
    updated_at: datetime


class StepOut(ORMModel):
    id: UUID
    step_key: str
    step_index: int
    kind: str
    handler: str
    status: str
    input: dict[str, Any]
    output: dict[str, Any]
    evidence: list[dict[str, Any]]
    attempts: int
    error: str | None
    started_at: datetime | None
    finished_at: datetime | None


class EventOut(ORMModel):
    id: int
    at: datetime
    event_type: str
    actor: str | None
    payload: dict[str, Any]


class ExecutionDetailOut(ExecutionOut):
    steps: list[StepOut] = Field(default_factory=list)
    events: list[EventOut] = Field(default_factory=list)


class RunResultOut(StrictModel):
    execution: ExecutionOut
    steps_executed: int
    status: str


class RuntimeSummaryOut(StrictModel):
    total: int
    by_status: dict[str, int]
    pending_steps: int
    dead_letters: int
    lease_expired: int
    avg_steps_per_execution: float


class HandlerOut(StrictModel):
    name: str
    kind: str
    read_only: bool = True
    description: str
