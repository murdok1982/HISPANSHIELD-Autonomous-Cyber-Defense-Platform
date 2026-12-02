"""Durable agent runtime: budgets, checkpoints, retries, DLQ and tenant isolation."""

from __future__ import annotations

from datetime import timedelta
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.crypto import hash_password
from app.core.db import utcnow
from app.main import app
from app.models.ai import Agent
from app.models.core import Membership, Organization, User
from app.modules.agent_runtime import service
from app.modules.agent_runtime.handlers import HANDLERS
from app.modules.agents.seed import seed_agent_catalog
from tests.conftest import login


@pytest.fixture
def agent(db) -> Agent:
    seed_agent_catalog(db, None)
    db.commit()
    row = db.execute(select(Agent).where(Agent.code == "soc_master")).scalar_one()
    return row


def _plan() -> list[dict]:
    return [
        {"key": "inventory", "kind": "tool", "handler": "inventory_snapshot"},
        {"key": "intel", "kind": "tool", "handler": "threat_indicators"},
        {"key": "incidents", "kind": "tool", "handler": "open_incidents"},
    ]


def _create(client: TestClient, agent: Agent, **overrides) -> dict:
    payload = {
        "agent_id": str(agent.id),
        "objective": "Build an initial triage picture",
        "autonomy_level": "A1",
        "plan": _plan(),
        "budget": {"max_steps": 10, "max_tool_calls": 10, "max_seconds": 120, "max_tokens": 1000},
        "max_attempts": 2,
    }
    payload.update(overrides)
    response = client.post("/api/v1/agent-runtime/executions", json=payload)
    assert response.status_code in {200, 201}, response.text
    return response.json()


def test_execution_runs_to_completion_with_checkpoints(auth_client: TestClient, agent: Agent) -> None:
    execution = _create(auth_client, agent)
    assert execution["status"] == "queued"

    run = auth_client.post(f"/api/v1/agent-runtime/executions/{execution['id']}/run", json={"max_steps": 10})
    assert run.status_code == 200, run.text
    body = run.json()
    assert body["status"] == "completed"
    assert body["steps_executed"] == 3

    detail = auth_client.get(f"/api/v1/agent-runtime/executions/{execution['id']}").json()
    assert detail["status"] == "completed"
    assert detail["usage"]["steps"] == 3
    assert detail["usage"]["tool_calls"] == 3
    assert detail["checkpoint_step"] == 2
    assert detail["checkpoint"]["last_step"] == "incidents"
    assert set(detail["output"]) >= {"inventory", "intel", "incidents", "summary"}
    assert all(step["status"] == "succeeded" for step in detail["steps"])
    assert {event["event_type"] for event in detail["events"]} >= {
        "created",
        "claimed",
        "step_succeeded",
        "completed",
    }

    summary = auth_client.get("/api/v1/agent-runtime/summary").json()
    assert summary["by_status"]["completed"] == 1
    assert summary["pending_steps"] == 0


def test_creation_is_idempotent_with_header(auth_client: TestClient, agent: Agent) -> None:
    payload = {
        "agent_id": str(agent.id),
        "objective": "Idempotent investigation",
        "plan": _plan(),
    }
    first = auth_client.post(
        "/api/v1/agent-runtime/executions",
        json=payload,
        headers={"Idempotency-Key": "run-001"},
    )
    second = auth_client.post(
        "/api/v1/agent-runtime/executions",
        json=payload,
        headers={"Idempotency-Key": "run-001"},
    )
    assert first.status_code == 201
    assert second.status_code == 200
    assert second.headers.get("Idempotent-Replayed") == "true"
    assert first.json()["id"] == second.json()["id"]


def test_budget_exhaustion_pauses_and_resume_extends(auth_client: TestClient, agent: Agent) -> None:
    execution = _create(
        auth_client,
        agent,
        budget={"max_steps": 2, "max_tool_calls": 10, "max_seconds": 120, "max_tokens": 1000},
    )
    run = auth_client.post(f"/api/v1/agent-runtime/executions/{execution['id']}/run", json={"max_steps": 10}).json()
    assert run["status"] == "paused"
    assert "budget_exhausted" in run["execution"]["error"]

    resumed = auth_client.post(
        f"/api/v1/agent-runtime/executions/{execution['id']}/resume",
        json={"budget": {"max_steps": 5, "max_tool_calls": 10, "max_seconds": 120, "max_tokens": 1000}},
    )
    assert resumed.status_code == 200, resumed.text
    assert resumed.json()["status"] == "queued"

    completed = auth_client.post(
        f"/api/v1/agent-runtime/executions/{execution['id']}/run", json={"max_steps": 10}
    ).json()
    assert completed["status"] == "completed"
    assert completed["execution"]["usage"]["steps"] == 3


def test_failure_retries_then_dead_letters_and_can_be_reconciled(
    auth_client: TestClient, agent: Agent, monkeypatch
) -> None:
    original = HANDLERS["inventory_snapshot"]

    def boom(*_args, **_kwargs):
        raise RuntimeError("collector unavailable")

    monkeypatch.setitem(HANDLERS, "inventory_snapshot", boom)
    execution = _create(auth_client, agent, max_attempts=1)
    run = auth_client.post(f"/api/v1/agent-runtime/executions/{execution['id']}/run", json={"max_steps": 10}).json()
    assert run["status"] == "dead_letter"
    detail = auth_client.get(f"/api/v1/agent-runtime/executions/{execution['id']}").json()
    assert detail["steps"][0]["status"] == "failed"
    assert "collector unavailable" in detail["steps"][0]["error"]
    assert any(event["event_type"] == "dead_letter" for event in detail["events"])

    monkeypatch.setitem(HANDLERS, "inventory_snapshot", original)
    reconciled = auth_client.post(f"/api/v1/agent-runtime/executions/{execution['id']}/reconcile")
    assert reconciled.status_code == 200, reconciled.text
    assert reconciled.json()["status"] == "queued"

    completed = auth_client.post(
        f"/api/v1/agent-runtime/executions/{execution['id']}/run", json={"max_steps": 10}
    ).json()
    assert completed["status"] == "completed"


def test_expired_lease_is_recovered(seeded, auth_client: TestClient, agent: Agent, db) -> None:
    execution = _create(auth_client, agent, plan=[_plan()[0]])
    claimed = service.claim_execution(db, UUID(execution["id"]), worker_id="crashed-worker")
    assert claimed is not None
    claimed.lease_expires_at = utcnow() - timedelta(seconds=1)
    db.commit()

    recovered = auth_client.post("/api/v1/agent-runtime/recover-leases")
    assert recovered.status_code == 200, recovered.text
    assert recovered.json()["recovered"] == 1

    completed = auth_client.post(
        f"/api/v1/agent-runtime/executions/{execution['id']}/run", json={"max_steps": 10}
    ).json()
    assert completed["status"] == "completed"


def test_cancellation_blocks_execution(auth_client: TestClient, agent: Agent) -> None:
    execution = _create(auth_client, agent)
    cancelled = auth_client.post(f"/api/v1/agent-runtime/executions/{execution['id']}/cancel")
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
    blocked = auth_client.post(f"/api/v1/agent-runtime/executions/{execution['id']}/run", json={"max_steps": 10})
    assert blocked.status_code == 409
    resume = auth_client.post(f"/api/v1/agent-runtime/executions/{execution['id']}/resume", json={})
    assert resume.status_code == 409


def test_execution_is_tenant_isolated(seeded, auth_client: TestClient, agent: Agent, db) -> None:
    execution = _create(auth_client, agent)
    other_org = Organization(slug="runtime-other", name="Runtime Other", kind="private")
    db.add(other_org)
    db.flush()
    user = User(
        email="runtime-other@hispanshield.eu",
        full_name="Runtime Other Admin",
        password_hash=hash_password("Runt1me-Other-Pass!2026"),
        status="active",
    )
    db.add(user)
    db.flush()
    db.add(Membership(org_id=other_org.id, user_id=user.id, role="org_admin", status="active"))
    db.commit()

    other = TestClient(app)
    login(other, email="runtime-other@hispanshield.eu", password="Runt1me-Other-Pass!2026")
    assert other.get(f"/api/v1/agent-runtime/executions/{execution['id']}").status_code == 404
    assert other.get("/api/v1/agent-runtime/executions").json()["items"] == []
    assert (
        other.post(f"/api/v1/agent-runtime/executions/{execution['id']}/run", json={"max_steps": 1}).status_code == 404
    )
