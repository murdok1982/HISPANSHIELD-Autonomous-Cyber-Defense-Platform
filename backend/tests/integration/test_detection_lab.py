"""Detection laboratory: metrics, versioning, independent approval and promotion."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from app.core.crypto import hash_password
from app.main import app
from app.models.core import Membership, Organization, User
from app.models.events import SecurityEvent
from tests.conftest import login

REVIEWER_EMAIL = "detection-reviewer@hispanshield.eu"
REVIEWER_PASSWORD = "Detect1on-Reviewer-Pass!"


def _add_reviewer(client: TestClient) -> None:
    response = client.post(
        "/api/v1/organizations/current/members",
        json={
            "email": REVIEWER_EMAIL,
            "full_name": "Detection Reviewer",
            "role": "soc_manager",
            "password": REVIEWER_PASSWORD,
        },
    )
    assert response.status_code == 201, response.text


def _reviewer() -> TestClient:
    client = TestClient(app)
    login(client, email=REVIEWER_EMAIL, password=REVIEWER_PASSWORD)
    return client


def _event(db, org_id, *, message: str, src_ip: str = "10.0.0.10", offset: int = 0) -> SecurityEvent:
    event = SecurityEvent(
        org_id=uuid.UUID(str(org_id)),
        event_uid=str(uuid.uuid4()),
        occurred_at=datetime.now(UTC) + timedelta(seconds=offset),
        class_uid=6003,
        class_name="Network Activity",
        severity_id=3,
        message=message,
        src_ip=src_ip,
        raw={},
        normalized={},
    )
    db.add(event)
    return event


def _rule(client: TestClient, definition: dict | None = None, **overrides) -> dict:
    payload = {
        "name": "Suspicious login detection",
        "description": "test rule",
        "severity": "high",
        "definition": definition or {"selection": {"message": {"contains": "suspicious login"}}, "condition": "and"},
        "mitre": ["T1078"],
        "tags": ["lab"],
    }
    payload.update(overrides)
    response = client.post("/api/v1/siem/rules", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def _dataset(client: TestClient, event_ids, labels: dict[str, str], name: str = "lab-dataset") -> dict:
    response = client.post(
        "/api/v1/siem/lab/datasets",
        json={
            "name": name,
            "description": "labelled events",
            "kind": "backtest",
            "event_ids": event_ids,
            "labels": labels,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _labelled_events(db, org_id) -> tuple[list[dict], dict[str, str]]:
    malicious = [_event(db, org_id, message="suspicious login attempt", offset=index) for index in range(5)]
    benign = [_event(db, org_id, message="normal traffic", offset=10 + index) for index in range(5)]
    db.commit()
    rows = malicious + benign
    labels = {str(event.id): "malicious" for event in malicious}
    labels.update({str(event.id): "benign" for event in benign})
    return [{"id": event.id} for event in rows], labels


def test_backtest_computes_precision_recall_and_confusion(seeded, auth_client: TestClient, db) -> None:
    events, labels = _labelled_events(db, seeded["org"].id)
    dataset = _dataset(auth_client, [event["id"] for event in events], labels)
    rule = _rule(auth_client)

    response = auth_client.post(
        "/api/v1/siem/lab/backtests",
        json={"rule_id": rule["id"], "dataset_id": dataset["id"]},
    )
    assert response.status_code == 201, response.text
    backtest = response.json()
    assert backtest["confusion"] == {"tp": 5, "fp": 0, "fn": 0, "tn": 5, "unknown": 0}
    assert backtest["metrics"]["precision"] == 1.0
    assert backtest["metrics"]["recall"] == 1.0
    assert backtest["metrics"]["f1"] == 1.0
    assert backtest["metrics"]["false_positive_rate"] == 0.0
    assert backtest["status"] == "passed"
    assert len(backtest["matched_event_ids"]) == 5


def test_threshold_rules_are_evaluated_over_the_dataset(seeded, auth_client: TestClient, db) -> None:
    noisy = [
        _event(db, org_id=seeded["org"].id, message="failed login", src_ip="10.0.0.66", offset=i) for i in range(5)
    ]
    other = [
        _event(db, org_id=seeded["org"].id, message="failed login", src_ip="10.0.0.99", offset=10 + i) for i in range(2)
    ]
    db.commit()
    rows = noisy + other
    labels = {str(event.id): "malicious" for event in noisy}
    labels.update({str(event.id): "benign" for event in other})
    dataset = _dataset(
        auth_client,
        [event.id for event in rows],
        labels,
        name="threshold-dataset",
    )
    definition = {
        "selection": {"message": {"contains": "failed login"}},
        "condition": "and",
        "threshold": {"count": 4, "group_by": ["src_ip"], "window_seconds": 300},
    }
    rule = _rule(auth_client, definition=definition, name="Brute force detection")
    backtest = auth_client.post(
        "/api/v1/siem/lab/backtests",
        json={"rule_id": rule["id"], "dataset_id": dataset["id"]},
    ).json()
    assert backtest["confusion"]["tp"] == 5
    assert backtest["confusion"]["fn"] == 0
    assert backtest["confusion"]["tn"] == 2
    assert backtest["confusion"]["fp"] == 0
    assert backtest["metrics"]["recall"] == 1.0


def test_version_requires_independent_approval_then_explicit_promotion(seeded, auth_client: TestClient, db) -> None:
    _add_reviewer(auth_client)
    events, labels = _labelled_events(db, seeded["org"].id)
    dataset = _dataset(auth_client, [event["id"] for event in events], labels)
    original_definition = {"selection": {"message": {"contains": "suspicious login"}}, "condition": "and"}
    rule = _rule(auth_client, definition=original_definition)

    version = auth_client.post(f"/api/v1/siem/rules/{rule['id']}/versions", json={"notes": "candidate"})
    assert version.status_code == 201, version.text
    version_body = version.json()
    assert version_body["version"] == rule["version"] + 1
    assert version_body["status"] == "draft"

    own_approval = auth_client.post(
        f"/api/v1/siem/lab/versions/{version_body['id']}/approve",
        json={"backtest_id": str(uuid.uuid4()), "min_precision": 0.5, "min_recall": 0.5},
    )
    assert own_approval.status_code == 403

    reviewer = _reviewer()
    missing_backtest = reviewer.post(
        f"/api/v1/siem/lab/versions/{version_body['id']}/approve",
        json={"backtest_id": str(uuid.uuid4()), "min_precision": 0.5, "min_recall": 0.5},
    )
    assert missing_backtest.status_code == 404

    backtest = auth_client.post(
        "/api/v1/siem/lab/backtests",
        json={"rule_id": rule["id"], "dataset_id": dataset["id"], "rule_version_id": version_body["id"]},
    ).json()

    strict = reviewer.post(
        f"/api/v1/siem/lab/versions/{version_body['id']}/approve",
        json={"backtest_id": backtest["id"], "min_precision": 0.99, "min_recall": 0.99},
    )
    assert strict.status_code == 200, strict.text
    assert strict.json()["status"] == "approved"

    changed_definition = {"selection": {"message": {"contains": "something else"}}, "condition": "and"}
    patched = auth_client.patch(f"/api/v1/siem/rules/{rule['id']}", json={"definition": changed_definition})
    assert patched.status_code == 200, patched.text

    promoted = auth_client.post(
        f"/api/v1/siem/rules/{rule['id']}/promote",
        json={"version_id": version_body["id"]},
    )
    assert promoted.status_code == 200, promoted.text
    body = promoted.json()
    assert body["version"] == version_body["version"]
    assert body["definition"] == original_definition

    history = auth_client.get(f"/api/v1/siem/rules/{rule['id']}/versions").json()
    statuses = {row["version"]: row["status"] for row in history}
    assert statuses[version_body["version"]] == "approved"

    summary = auth_client.get("/api/v1/siem/lab/summary").json()
    assert summary["datasets"] == 1
    assert summary["backtests"] == 1
    assert summary["approved_precision"] == 1.0


def test_unapproved_version_cannot_be_promoted(seeded, auth_client: TestClient, db) -> None:
    rule = _rule(auth_client)
    version = auth_client.post(f"/api/v1/siem/rules/{rule['id']}/versions", json={}).json()
    promoted = auth_client.post(f"/api/v1/siem/rules/{rule['id']}/promote", json={"version_id": version["id"]})
    assert promoted.status_code == 409
    assert promoted.json()["error"]["code"] == "version_not_approved"

    rejected = auth_client.post(f"/api/v1/siem/lab/versions/{version['id']}/reject", json={"note": "false positives"})
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "rejected"


def test_dataset_rejects_foreign_events(seeded, auth_client: TestClient, db) -> None:
    foreign = _event(db, org_id=seeded["org"].id, message="foreign")
    db.commit()
    other_org = Organization(slug="lab-other", name="Lab Other", kind="private")
    db.add(other_org)
    db.flush()
    user = User(
        email="lab-other@hispanshield.eu",
        full_name="Lab Other Admin",
        password_hash=hash_password("L4b-Other-Pass!2026"),
        status="active",
    )
    db.add(user)
    db.flush()
    db.add(Membership(org_id=other_org.id, user_id=user.id, role="org_admin", status="active"))
    db.commit()

    other = TestClient(app)
    login(other, email="lab-other@hispanshield.eu", password="L4b-Other-Pass!2026")
    response = other.post(
        "/api/v1/siem/lab/datasets",
        json={"name": "foreign", "event_ids": [foreign.id], "labels": {str(foreign.id): "benign"}},
    )
    assert response.status_code == 422
    assert "Events not found" in response.text
