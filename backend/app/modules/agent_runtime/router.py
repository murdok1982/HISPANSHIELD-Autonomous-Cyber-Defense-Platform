"""Durable agent runtime API: bounded read-only investigations with checkpoints."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response
from sqlalchemy import func, select

from app.core.deps import RequestContext, require_permission
from app.core.errors import Conflict
from app.core.schemas import Page, paginate
from app.models.agent_runtime import AgentExecution
from app.modules.agent_runtime import service
from app.modules.agent_runtime.handlers import HANDLER_DESCRIPTIONS, HANDLERS
from app.modules.agent_runtime.schemas import (
    ExecutionCreate,
    ExecutionDetailOut,
    ExecutionOut,
    HandlerOut,
    ResumeRequest,
    RunRequest,
    RunResultOut,
    RuntimeSummaryOut,
)

router = APIRouter(prefix="/agent-runtime", tags=["Agent Runtime"])


@router.get("/handlers", response_model=list[HandlerOut], summary="Registered read-only handlers")
def list_handlers(ctx: RequestContext = Depends(require_permission("agent_runtime:read"))) -> list[HandlerOut]:
    return [
        HandlerOut(name=name, kind="read_only", description=HANDLER_DESCRIPTIONS.get(name, name))
        for name in sorted(HANDLERS)
    ]


@router.get("/summary", response_model=RuntimeSummaryOut, summary="Execution and worker queue counters")
def summary(ctx: RequestContext = Depends(require_permission("agent_runtime:read"))) -> RuntimeSummaryOut:
    return service.runtime_summary(ctx.db, ctx.org.id)


@router.get("/executions", response_model=Page[ExecutionOut], summary="List executions")
def list_executions(
    ctx: RequestContext = Depends(require_permission("agent_runtime:read")),
    status: str | None = Query(default=None, max_length=20),
    agent_id: UUID | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> Page[ExecutionOut]:
    stmt = select(AgentExecution).where(AgentExecution.org_id == ctx.org.id)
    if status:
        stmt = stmt.where(AgentExecution.status == status)
    if agent_id:
        stmt = stmt.where(AgentExecution.agent_id == agent_id)
    stmt = stmt.order_by(AgentExecution.created_at.desc(), AgentExecution.id.asc())
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(ctx.db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars())
    return Page[ExecutionOut](
        **paginate([ExecutionOut.model_validate(row) for row in rows], int(total), page, page_size)
    )


@router.post(
    "/executions",
    response_model=ExecutionOut,
    status_code=201,
    summary="Create a durable read-only investigation",
)
def create_execution(
    payload: ExecutionCreate,
    response: Response,
    ctx: RequestContext = Depends(require_permission("agent_runtime:write")),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> ExecutionOut:
    if idempotency_key and len(idempotency_key) > 120:
        raise Conflict("Idempotency-Key must be at most 120 characters")
    execution, created = service.create_execution(
        ctx.db,
        ctx.org.id,
        payload,
        actor=ctx.actor_email or ctx.actor_id,
        idempotency_key=idempotency_key,
    )
    if not created:
        response.status_code = 200
        response.headers["Idempotent-Replayed"] = "true"
    ctx.audit(
        action="agent_runtime.execution.create" if created else "agent_runtime.execution.replay",
        resource_type="agent_execution",
        resource_id=str(execution.id),
        payload={"steps": len(payload.plan), "autonomy_level": payload.autonomy_level},
    )
    ctx.db.commit()
    return ExecutionOut.model_validate(execution)


@router.get("/executions/{execution_id}", response_model=ExecutionDetailOut, summary="Execution detail")
def execution_detail(
    execution_id: UUID, ctx: RequestContext = Depends(require_permission("agent_runtime:read"))
) -> ExecutionDetailOut:
    return service.execution_detail(ctx.db, ctx.org.id, execution_id)


@router.post(
    "/executions/{execution_id}/run",
    response_model=RunResultOut,
    summary="Run the next bounded batch of steps",
)
def run_execution(
    execution_id: UUID,
    payload: RunRequest,
    ctx: RequestContext = Depends(require_permission("agent_runtime:run")),
) -> RunResultOut:
    execution = service.get_execution(ctx.db, ctx.org.id, execution_id)
    if execution.status != "queued":
        raise Conflict(f"Execution is {execution.status}; resume it before running")
    claimed = service.claim_execution(
        ctx.db, execution_id, worker_id=f"api:{ctx.actor_id or 'anonymous'}", org_id=ctx.org.id
    )
    if claimed is None:
        raise Conflict("Execution could not be claimed (lease or availability)")
    result = service.run_execution(
        ctx.db,
        claimed,
        worker_id=f"api:{ctx.actor_id or 'anonymous'}",
        max_steps=payload.max_steps,
        actor=ctx.actor_email or ctx.actor_id,
    )
    ctx.audit(
        action="agent_runtime.execution.run",
        resource_type="agent_execution",
        resource_id=str(claimed.id),
        payload={"steps_executed": result.steps_executed, "status": result.status},
    )
    ctx.db.commit()
    return result


@router.post(
    "/executions/{execution_id}/resume",
    response_model=ExecutionOut,
    summary="Resume a paused or dead-letter execution, optionally extending its budget",
)
def resume_execution(
    execution_id: UUID,
    payload: ResumeRequest,
    ctx: RequestContext = Depends(require_permission("agent_runtime:write")),
) -> ExecutionOut:
    execution = service.resume_execution(
        ctx.db, ctx.org.id, execution_id, payload, actor=ctx.actor_email or ctx.actor_id
    )
    ctx.audit(
        action="agent_runtime.execution.resume",
        resource_type="agent_execution",
        resource_id=str(execution.id),
        payload={"budget": execution.budget},
    )
    ctx.db.commit()
    return ExecutionOut.model_validate(execution)


@router.post(
    "/executions/{execution_id}/cancel",
    response_model=ExecutionOut,
    summary="Cancel an execution",
)
def cancel_execution(
    execution_id: UUID,
    ctx: RequestContext = Depends(require_permission("agent_runtime:write")),
) -> ExecutionOut:
    execution = service.cancel_execution(ctx.db, ctx.org.id, execution_id, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="agent_runtime.execution.cancel",
        resource_type="agent_execution",
        resource_id=str(execution.id),
    )
    ctx.db.commit()
    return ExecutionOut.model_validate(execution)


@router.post(
    "/executions/{execution_id}/reconcile",
    response_model=ExecutionOut,
    summary="Return a dead-letter execution to the queue",
)
def reconcile_execution(
    execution_id: UUID,
    ctx: RequestContext = Depends(require_permission("agent_runtime:admin")),
) -> ExecutionOut:
    execution = service.reconcile_dead_letter(ctx.db, ctx.org.id, execution_id, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="agent_runtime.execution.reconcile",
        resource_type="agent_execution",
        resource_id=str(execution.id),
    )
    ctx.db.commit()
    return ExecutionOut.model_validate(execution)


@router.post("/recover-leases", summary="Requeue executions whose worker lease expired")
def recover_leases(
    ctx: RequestContext = Depends(require_permission("agent_runtime:admin")),
) -> dict[str, int]:
    recovered = service.recover_expired_leases(ctx.db, org_id=ctx.org.id)
    ctx.audit(
        action="agent_runtime.leases.recover",
        resource_type="agent_execution",
        payload={"recovered": recovered},
    )
    ctx.db.commit()
    return {"recovered": recovered}
