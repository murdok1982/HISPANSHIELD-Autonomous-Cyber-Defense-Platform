"""Durable, budgeted agent runtime with leases, checkpoints and a dead-letter queue."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.core.errors import Conflict, NotFound, ValidationFailure
from app.models.agent_runtime import AgentExecution, AgentExecutionEvent, AgentExecutionStep
from app.models.ai import Agent
from app.modules.agent_runtime.handlers import HANDLERS, HandlerResult
from app.modules.agent_runtime.schemas import (
    Budget,
    EventOut,
    ExecutionCreate,
    ExecutionDetailOut,
    ExecutionOut,
    ResumeRequest,
    RunResultOut,
    RuntimeSummaryOut,
    StepOut,
)

TERMINAL_STATUSES = {"completed", "cancelled"}
RETRYABLE_STATUSES = {"queued", "paused", "dead_letter"}
LEASE_SECONDS = 180
MAX_BACKOFF_SECONDS = 300
MAX_OUTPUT_STEPS = 200


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=utcnow().tzinfo)


def _event(
    db: Session,
    execution: AgentExecution,
    event_type: str,
    *,
    actor: str | None = None,
    payload: dict[str, Any] | None = None,
) -> None:
    db.add(
        AgentExecutionEvent(
            org_id=execution.org_id,
            execution_id=execution.id,
            event_type=event_type,
            actor=actor,
            payload=payload or {},
        )
    )


def get_execution(db: Session, org_id: UUID, execution_id: UUID) -> AgentExecution:
    execution = db.get(AgentExecution, execution_id)
    if execution is None or execution.org_id != org_id:
        raise NotFound("Agent execution")
    return execution


def _agent_for(db: Session, org_id: UUID, agent_id: UUID) -> Agent:
    agent = db.get(Agent, agent_id)
    if agent is None or (agent.org_id is not None and agent.org_id != org_id):
        raise NotFound("Agent")
    if not agent.enabled:
        raise Conflict("Agent is disabled")
    return agent


def _budget_dict(budget: Budget) -> dict[str, int]:
    return budget.model_dump()


def create_execution(
    db: Session,
    org_id: UUID,
    payload: ExecutionCreate,
    *,
    actor: str | None,
    idempotency_key: str | None = None,
) -> tuple[AgentExecution, bool]:
    """Return ``(execution, created)``. Idempotent when a key is supplied."""
    if idempotency_key:
        existing = db.execute(
            select(AgentExecution).where(
                AgentExecution.org_id == org_id,
                AgentExecution.idempotency_key == idempotency_key,
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing, False

    agent = _agent_for(db, org_id, payload.agent_id)
    if payload.autonomy_level > agent.max_autonomy:
        raise ValidationFailure(
            [
                {
                    "field": "autonomy_level",
                    "message": f"Requested {payload.autonomy_level} exceeds agent maximum {agent.max_autonomy}",
                }
            ]
        )
    for step in payload.plan:
        if step.handler not in HANDLERS:
            raise ValidationFailure([{"field": "plan", "message": f"Unknown handler: {step.handler}"}])
    if payload.parent_execution_id is not None:
        parent = get_execution(db, org_id, payload.parent_execution_id)
        if parent.status not in {"running", "queued", "paused"}:
            raise Conflict("Parent execution is not active")

    execution = AgentExecution(
        org_id=org_id,
        agent_id=agent.id,
        parent_execution_id=payload.parent_execution_id,
        objective=payload.objective,
        status="queued",
        autonomy_level=payload.autonomy_level,
        plan=[step.model_dump() for step in payload.plan],
        input=payload.input,
        output={},
        budget=_budget_dict(payload.budget),
        usage={"steps": 0, "tool_calls": 0, "tokens": 0, "elapsed_seconds": 0},
        checkpoint={},
        checkpoint_step=0,
        idempotency_key=idempotency_key,
        attempts=0,
        max_attempts=payload.max_attempts,
        available_at=utcnow(),
        created_by=actor,
    )
    db.add(execution)
    db.flush()
    for index, step in enumerate(payload.plan):
        db.add(
            AgentExecutionStep(
                org_id=org_id,
                execution_id=execution.id,
                step_key=step.key,
                step_index=index,
                kind=step.kind,
                handler=step.handler,
                input=step.input,
                status="pending",
            )
        )
    _event(db, execution, "created", actor=actor, payload={"steps": len(payload.plan)})
    db.flush()
    return execution, True


def claim_execution(
    db: Session, execution_id: UUID, *, worker_id: str, org_id: UUID | None = None
) -> AgentExecution | None:
    stmt = select(AgentExecution).where(
        AgentExecution.id == execution_id,
        AgentExecution.status == "queued",
        AgentExecution.available_at <= utcnow(),
    )
    if org_id is not None:
        stmt = stmt.where(AgentExecution.org_id == org_id)
    execution = db.execute(stmt.with_for_update(skip_locked=True)).scalar_one_or_none()
    if execution is None:
        return None
    _lease(db, execution, worker_id, actor="runtime")
    return execution


def claim_next(db: Session, *, worker_id: str, org_id: UUID | None = None) -> AgentExecution | None:
    stmt = select(AgentExecution).where(
        AgentExecution.status == "queued",
        AgentExecution.available_at <= utcnow(),
    )
    if org_id is not None:
        stmt = stmt.where(AgentExecution.org_id == org_id)
    execution = db.execute(
        stmt.order_by(AgentExecution.available_at.asc(), AgentExecution.created_at.asc())
        .with_for_update(skip_locked=True)
        .limit(1)
    ).scalar_one_or_none()
    if execution is None:
        return None
    _lease(db, execution, worker_id, actor="runtime")
    return execution


def _lease(db: Session, execution: AgentExecution, worker_id: str, *, actor: str | None) -> None:
    now = utcnow()
    lease_seconds = min(600, max(LEASE_SECONDS, int(execution.budget.get("max_seconds", LEASE_SECONDS))))
    execution.status = "running"
    execution.lease_owner = worker_id
    execution.lease_expires_at = now + timedelta(seconds=lease_seconds)
    execution.attempts += 1
    execution.available_at = now
    if execution.started_at is None:
        execution.started_at = now
    _event(
        db,
        execution,
        "claimed",
        actor=actor,
        payload={"worker_id": worker_id, "attempt": execution.attempts},
    )
    db.flush()


def _elapsed_seconds(execution: AgentExecution) -> int:
    if execution.started_at is None:
        return 0
    return int((utcnow() - _as_utc(execution.started_at)).total_seconds())


def _pause(db: Session, execution: AgentExecution, reason: str, *, actor: str | None = None) -> None:
    execution.status = "paused"
    execution.error = reason
    execution.lease_owner = None
    execution.lease_expires_at = None
    execution.available_at = utcnow()
    _event(db, execution, "paused", actor=actor, payload={"reason": reason})
    db.flush()


def _complete(db: Session, execution: AgentExecution, *, actor: str | None) -> None:
    execution.status = "completed"
    execution.finished_at = utcnow()
    execution.lease_owner = None
    execution.lease_expires_at = None
    execution.usage = {**execution.usage, "elapsed_seconds": _elapsed_seconds(execution)}
    execution.output = {
        **execution.output,
        "summary": {
            "steps": execution.usage.get("steps", 0),
            "tool_calls": execution.usage.get("tool_calls", 0),
            "checkpoint_step": execution.checkpoint_step,
        },
    }
    _event(db, execution, "completed", actor=actor, payload={"steps": execution.usage.get("steps", 0)})
    db.flush()


def _budget_exhausted(execution: AgentExecution) -> str | None:
    budget = execution.budget
    usage = execution.usage
    if int(usage.get("steps", 0)) >= int(budget.get("max_steps", 20)):
        return "budget_exhausted:max_steps"
    if int(usage.get("tool_calls", 0)) >= int(budget.get("max_tool_calls", 20)):
        return "budget_exhausted:max_tool_calls"
    if int(usage.get("tokens", 0)) >= int(budget.get("max_tokens", 20000)):
        return "budget_exhausted:max_tokens"
    if _elapsed_seconds(execution) >= int(budget.get("max_seconds", 300)):
        return "budget_exhausted:max_seconds"
    return None


def _next_pending_step(db: Session, execution: AgentExecution) -> AgentExecutionStep | None:
    return db.execute(
        select(AgentExecutionStep)
        .where(
            AgentExecutionStep.execution_id == execution.id,
            AgentExecutionStep.org_id == execution.org_id,
            AgentExecutionStep.status == "pending",
        )
        .order_by(AgentExecutionStep.step_index.asc())
        .limit(1)
    ).scalar_one_or_none()


def _handle_failure(
    db: Session,
    execution: AgentExecution,
    step: AgentExecutionStep,
    exc: Exception,
    *,
    actor: str | None,
) -> None:
    message = f"{type(exc).__name__}: {exc}"[:2000]
    step.status = "failed"
    step.error = message
    step.finished_at = utcnow()
    if execution.attempts >= execution.max_attempts:
        execution.status = "dead_letter"
        execution.finished_at = utcnow()
        execution.lease_owner = None
        execution.lease_expires_at = None
        _event(
            db,
            execution,
            "dead_letter",
            actor=actor,
            payload={"step": step.step_key, "error": message, "attempts": execution.attempts},
        )
    else:
        step.status = "pending"
        backoff = min(MAX_BACKOFF_SECONDS, 5 * (2 ** max(0, execution.attempts - 1)))
        execution.status = "queued"
        execution.available_at = utcnow() + timedelta(seconds=backoff)
        execution.lease_owner = None
        execution.lease_expires_at = None
        _event(
            db,
            execution,
            "retry_scheduled",
            actor=actor,
            payload={"step": step.step_key, "backoff_seconds": backoff, "error": message},
        )
    db.flush()


def _run_step(
    db: Session,
    execution: AgentExecution,
    step: AgentExecutionStep,
    *,
    actor: str | None,
) -> None:
    handler: Callable[[Session, UUID, dict], HandlerResult] = HANDLERS[step.handler]
    step.status = "running"
    step.attempts += 1
    step.started_at = utcnow()
    _event(db, execution, "step_started", actor=actor, payload={"step": step.step_key, "handler": step.handler})
    try:
        result = handler(db, execution.org_id, step.input or {})
    except Exception as exc:  # noqa: BLE001 - failure is persisted and retried/dead-lettered
        _handle_failure(db, execution, step, exc, actor=actor)
        return
    step.output = result.data
    step.evidence = result.evidence[:50]
    step.status = "succeeded"
    step.error = None
    step.finished_at = utcnow()
    usage = dict(execution.usage or {})
    usage["steps"] = int(usage.get("steps", 0)) + 1
    if step.kind == "tool":
        usage["tool_calls"] = int(usage.get("tool_calls", 0)) + 1
    usage["tokens"] = int(usage.get("tokens", 0))
    usage["elapsed_seconds"] = _elapsed_seconds(execution)
    execution.usage = usage
    output = dict(execution.output or {})
    if len(output) < MAX_OUTPUT_STEPS:
        output[step.step_key] = result.data
    execution.output = output
    checkpoint = dict(execution.checkpoint or {})
    checkpoint.update({"last_step": step.step_key, "last_index": step.step_index, "summary": result.summary})
    execution.checkpoint = checkpoint
    execution.checkpoint_step = step.step_index
    execution.lease_expires_at = utcnow() + timedelta(seconds=LEASE_SECONDS)
    _event(
        db,
        execution,
        "step_succeeded",
        actor=actor,
        payload={"step": step.step_key, "summary": result.summary},
    )
    db.flush()


def run_execution(
    db: Session,
    execution: AgentExecution,
    *,
    worker_id: str,
    max_steps: int = 20,
    actor: str | None = None,
) -> RunResultOut:
    steps_executed = 0
    while steps_executed < max_steps and execution.status == "running":
        step = _next_pending_step(db, execution)
        if step is None:
            _complete(db, execution, actor=actor)
            break
        reason = _budget_exhausted(execution)
        if reason:
            _pause(db, execution, reason, actor=actor)
            break
        _run_step(db, execution, step, actor=actor)
        steps_executed += 1
        if execution.status in {"dead_letter", "paused"}:
            break
    if execution.status == "running" and steps_executed >= max_steps:
        execution.status = "queued"
        execution.lease_owner = None
        execution.lease_expires_at = None
        execution.available_at = utcnow()
        _event(db, execution, "yielded", actor=actor, payload={"steps_executed": steps_executed})
        db.flush()
    return RunResultOut(
        execution=ExecutionOut.model_validate(execution),
        steps_executed=steps_executed,
        status=execution.status,
    )


def run_until_idle(
    db: Session,
    *,
    worker_id: str,
    org_id: UUID | None = None,
    max_executions: int = 10,
    max_steps_per_execution: int = 50,
) -> dict[str, int]:
    processed = 0
    steps = 0
    completed = 0
    dead_letters = 0
    while processed < max_executions:
        execution = claim_next(db, worker_id=worker_id, org_id=org_id)
        if execution is None:
            break
        result = run_execution(db, execution, worker_id=worker_id, max_steps=max_steps_per_execution, actor="worker")
        processed += 1
        steps += result.steps_executed
        if execution.status == "completed":
            completed += 1
        elif execution.status == "dead_letter":
            dead_letters += 1
        db.commit()
    return {
        "executions": processed,
        "steps": steps,
        "completed": completed,
        "dead_letters": dead_letters,
    }


def resume_execution(
    db: Session,
    org_id: UUID,
    execution_id: UUID,
    payload: ResumeRequest,
    *,
    actor: str | None,
) -> AgentExecution:
    execution = get_execution(db, org_id, execution_id)
    if execution.status in TERMINAL_STATUSES:
        raise Conflict("Completed or cancelled executions cannot be resumed")
    if payload.budget is not None:
        execution.budget = Budget(**execution.budget).merged(payload.budget).model_dump()
    if execution.status == "dead_letter":
        failed = db.execute(
            select(AgentExecutionStep).where(
                AgentExecutionStep.execution_id == execution.id,
                AgentExecutionStep.status == "failed",
            )
        ).scalars()
        for step in failed:
            step.status = "pending"
    execution.status = "queued"
    execution.error = None
    execution.available_at = utcnow()
    execution.lease_owner = None
    execution.lease_expires_at = None
    _event(db, execution, "resumed", actor=actor, payload={"budget": execution.budget})
    db.flush()
    return execution


def cancel_execution(db: Session, org_id: UUID, execution_id: UUID, *, actor: str | None) -> AgentExecution:
    execution = get_execution(db, org_id, execution_id)
    if execution.status == "cancelled":
        return execution
    if execution.status == "completed":
        raise Conflict("Completed executions cannot be cancelled")
    execution.status = "cancelled"
    execution.finished_at = utcnow()
    execution.lease_owner = None
    execution.lease_expires_at = None
    _event(db, execution, "cancelled", actor=actor)
    db.flush()
    return execution


def recover_expired_leases(db: Session, *, org_id: UUID | None = None) -> int:
    stmt = select(AgentExecution).where(
        AgentExecution.status == "running",
        AgentExecution.lease_expires_at.is_not(None),
        AgentExecution.lease_expires_at < utcnow(),
    )
    if org_id is not None:
        stmt = stmt.where(AgentExecution.org_id == org_id)
    rows = list(db.execute(stmt.with_for_update(skip_locked=True)).scalars())
    for execution in rows:
        running_steps = db.execute(
            select(AgentExecutionStep).where(
                AgentExecutionStep.execution_id == execution.id,
                AgentExecutionStep.status == "running",
            )
        ).scalars()
        for step in running_steps:
            step.status = "pending"
        execution.status = "queued"
        execution.lease_owner = None
        execution.lease_expires_at = None
        execution.available_at = utcnow()
        _event(db, execution, "lease_expired", actor="runtime")
    db.flush()
    return len(rows)


def execution_detail(db: Session, org_id: UUID, execution_id: UUID) -> ExecutionDetailOut:
    execution = get_execution(db, org_id, execution_id)
    steps = list(
        db.execute(
            select(AgentExecutionStep)
            .where(
                AgentExecutionStep.org_id == org_id,
                AgentExecutionStep.execution_id == execution.id,
            )
            .order_by(AgentExecutionStep.step_index.asc())
        ).scalars()
    )
    events = list(
        db.execute(
            select(AgentExecutionEvent)
            .where(
                AgentExecutionEvent.org_id == org_id,
                AgentExecutionEvent.execution_id == execution.id,
            )
            .order_by(AgentExecutionEvent.at.asc(), AgentExecutionEvent.id.asc())
        ).scalars()
    )
    return ExecutionDetailOut(
        **ExecutionOut.model_validate(execution).model_dump(),
        steps=[StepOut.model_validate(step) for step in steps],
        events=[EventOut.model_validate(event) for event in events],
    )


def runtime_summary(db: Session, org_id: UUID) -> RuntimeSummaryOut:
    rows = db.execute(
        select(AgentExecution.status, func.count())
        .where(AgentExecution.org_id == org_id)
        .group_by(AgentExecution.status)
    ).all()
    by_status = {row[0]: row[1] for row in rows}
    pending = db.execute(
        select(func.count())
        .select_from(AgentExecutionStep)
        .join(AgentExecution, AgentExecution.id == AgentExecutionStep.execution_id)
        .where(
            AgentExecutionStep.org_id == org_id,
            AgentExecutionStep.status == "pending",
            AgentExecution.status.in_(("queued", "running", "paused")),
        )
    ).scalar_one()
    expired = db.execute(
        select(func.count())
        .select_from(AgentExecution)
        .where(
            AgentExecution.org_id == org_id,
            AgentExecution.status == "running",
            AgentExecution.lease_expires_at.is_not(None),
            AgentExecution.lease_expires_at < utcnow(),
        )
    ).scalar_one()
    completed = list(
        db.execute(
            select(AgentExecution.usage).where(AgentExecution.org_id == org_id, AgentExecution.status == "completed")
        ).scalars()
    )
    total_completed = len(completed)
    total_steps = sum(int((usage or {}).get("steps", 0)) for usage in completed)
    return RuntimeSummaryOut(
        total=sum(by_status.values()),
        by_status=by_status,
        pending_steps=int(pending),
        dead_letters=by_status.get("dead_letter", 0),
        lease_expired=int(expired),
        avg_steps_per_execution=round(total_steps / total_completed, 2) if total_completed else 0.0,
    )


def reconcile_dead_letter(db: Session, org_id: UUID, execution_id: UUID, *, actor: str | None) -> AgentExecution:
    execution = get_execution(db, org_id, execution_id)
    if execution.status != "dead_letter":
        raise Conflict("Only dead-letter executions can be reconciled")
    execution.max_attempts = min(5, execution.max_attempts + 1)
    execution.status = "queued"
    execution.error = None
    execution.available_at = utcnow()
    failed = db.execute(
        select(AgentExecutionStep).where(
            AgentExecutionStep.execution_id == execution.id,
            AgentExecutionStep.status == "failed",
        )
    ).scalars()
    for step in failed:
        step.status = "pending"
    _event(db, execution, "reconciled", actor=actor, payload={"max_attempts": execution.max_attempts})
    db.flush()
    return execution
