"""European compliance intelligence: NIS2 deadlines, RoPA, DPIA and evidence expiry."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from app.core.crypto import hash_password
from app.core.db import utcnow
from app.main import app
from app.models.compliance import (
    ComplianceAssessment,
    ComplianceControl,
    ComplianceControlStatus,
    ComplianceFramework,
    ControlEvidenceLink,
)
from app.models.core import Membership, Organization, User
from app.models.incidents import Evidence
from tests.conftest import login

BASE = "/api/v1/compliance"


def _member(client: TestClient, email: str, role: str, password: str) -> None:
    response = client.post(
        "/api/v1/organizations/current/members",
        json={"email": email, "full_name": role, "role": role, "password": password},
    )
    assert response.status_code == 201, response.text


def _login(email: str, password: str) -> TestClient:
    client = TestClient(app)
    login(client, email=email, password=password)
    return client


def _incident(client: TestClient, *, detected_at: datetime | None = None) -> dict:
    payload = {"title": "NIS2 significant incident", "severity": "high"}
    if detected_at is not None:
        payload["detected_at"] = detected_at.isoformat()
    response = client.post("/api/v1/incidents", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def test_nis2_tracker_enforces_sequence_and_deadlines(auth_client: TestClient) -> None:
    incident = _incident(auth_client)
    created = auth_client.post(
        f"{BASE}/nis2/notifications",
        json={"incident_id": incident["id"], "authority": "CSIRT-ES", "reference": "NIS2-1"},
    )
    assert created.status_code == 201, created.text
    tracker = created.json()
    early_due = datetime.fromisoformat(tracker["early_warning_due_at"])
    notification_due = datetime.fromisoformat(tracker["notification_due_at"])
    assert notification_due - early_due == timedelta(hours=48)

    duplicate = auth_client.post(f"{BASE}/nis2/notifications", json={"incident_id": incident["id"]})
    assert duplicate.status_code == 409

    skipped = auth_client.post(f"{BASE}/nis2/notifications/{tracker['id']}/advance", json={"stage": "notification"})
    assert skipped.status_code == 409

    early = auth_client.post(
        f"{BASE}/nis2/notifications/{tracker['id']}/advance",
        json={"stage": "early_warning", "notes": "24h warning"},
    )
    assert early.status_code == 200, early.text
    assert early.json()["status"] == "early_warning"
    assert early.json()["early_warning_sent_at"] is not None

    notification = auth_client.post(
        f"{BASE}/nis2/notifications/{tracker['id']}/advance", json={"stage": "notification"}
    )
    assert notification.status_code == 200
    final = auth_client.post(f"{BASE}/nis2/notifications/{tracker['id']}/advance", json={"stage": "final_report"})
    assert final.status_code == 200
    closed = auth_client.post(f"{BASE}/nis2/notifications/{tracker['id']}/advance", json={"stage": "closed"})
    assert closed.status_code == 200
    assert closed.json()["status"] == "closed"

    summary = auth_client.get(f"{BASE}/nis2/summary").json()
    assert summary["total"] == 1
    assert summary["by_status"]["closed"] == 1
    assert summary["late"] == 0


def test_nis2_late_warning_is_flagged(auth_client: TestClient) -> None:
    incident = _incident(auth_client, detected_at=datetime.now(UTC) - timedelta(hours=48))
    tracker = auth_client.post(f"{BASE}/nis2/notifications", json={"incident_id": incident["id"]}).json()
    early = auth_client.post(f"{BASE}/nis2/notifications/{tracker['id']}/advance", json={"stage": "early_warning"})
    assert early.status_code == 200
    body = early.json()
    assert body["late"] is True
    assert body["early_warning_overdue"] is False
    assert body["notification_overdue"] is False


def test_ropa_validates_transfers_and_active_measures(auth_client: TestClient) -> None:
    invalid = auth_client.post(
        f"{BASE}/ropa",
        json={
            "name": "HR processing",
            "purpose": "Employee administration",
            "lawful_basis": "contract",
            "data_categories": ["identity", "payroll"],
            "data_subjects": ["employees"],
            "retention_period": "10 years",
            "security_measures": [],
            "controller": "HISPANSHIELD",
            "status": "active",
        },
    )
    assert invalid.status_code == 422

    transfers = auth_client.post(
        f"{BASE}/ropa",
        json={
            "name": "Cloud analytics",
            "purpose": "Security analytics on telemetry",
            "lawful_basis": "legitimate_interests",
            "data_categories": ["telemetry"],
            "data_subjects": ["customers"],
            "retention_period": "2 years",
            "security_measures": ["encryption", "rbac"],
            "controller": "HISPANSHIELD",
            "international_transfers": True,
        },
    )
    assert transfers.status_code == 422

    created = auth_client.post(
        f"{BASE}/ropa",
        json={
            "name": "Security telemetry",
            "purpose": "Detect and respond to cyber threats",
            "lawful_basis": "legitimate_interests",
            "data_categories": ["telemetry", "identity"],
            "data_subjects": ["customers", "employees"],
            "retention_period": "18 months",
            "security_measures": ["encryption", "rbac"],
            "controller": "HISPANSHIELD",
            "status": "draft",
        },
    )
    assert created.status_code == 201, created.text
    activity = created.json()

    activated = auth_client.patch(f"{BASE}/ropa/{activity['id']}", json={"status": "active"})
    assert activated.status_code == 200
    assert activated.json()["status"] == "active"

    duplicate = auth_client.post(
        f"{BASE}/ropa",
        json={
            "name": "Security telemetry",
            "purpose": "Duplicate processing purpose",
            "lawful_basis": "contract",
            "data_categories": ["x"],
            "data_subjects": ["y"],
            "retention_period": "1 year",
            "security_measures": ["encryption"],
            "controller": "HISPANSHIELD",
            "status": "draft",
        },
    )
    assert duplicate.status_code == 409


def test_dpia_requires_two_independent_decisions(auth_client: TestClient) -> None:
    _member(auth_client, "dpia-reviewer@hispanshield.eu", "compliance_officer", "Dp1a-Reviewer-Pass!")
    _member(auth_client, "dpia-approver@hispanshield.eu", "org_admin", "Dp1a-Approver-Pass!")

    activity = auth_client.post(
        f"{BASE}/ropa",
        json={
            "name": "DPIA scope",
            "purpose": "Process security telemetry",
            "lawful_basis": "legitimate_interests",
            "data_categories": ["telemetry"],
            "data_subjects": ["customers"],
            "retention_period": "1 year",
            "security_measures": ["encryption"],
            "controller": "HISPANSHIELD",
        },
    ).json()
    dpia = auth_client.post(
        f"{BASE}/dpia",
        json={
            "processing_activity_id": activity["id"],
            "title": "Telemetry DPIA",
            "description": "Assess privacy risk of telemetry processing",
            "necessity_assessment": "Necessary for detecting cyber attacks",
            "risks": [{"risk": "re-identification", "likelihood": "low", "impact": "high"}],
            "mitigations": [{"control": "pseudonymisation", "effect": "high"}],
            "residual_risk": "medium",
            "residual_risk_score": 40,
            "expires_at": (datetime.now(UTC) - timedelta(days=1)).isoformat(),
        },
    )
    assert dpia.status_code == 201, dpia.text
    body = dpia.json()
    assert body["expired"] is True

    reviewer = _login("dpia-reviewer@hispanshield.eu", "Dp1a-Reviewer-Pass!")
    submitted = reviewer.post(f"{BASE}/dpia/{body['id']}/decision", json={"decision": "in_review"})
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["reviewed_by"] == "dpia-reviewer@hispanshield.eu"

    author_approval = auth_client.post(f"{BASE}/dpia/{body['id']}/decision", json={"decision": "approved"})
    assert author_approval.status_code == 403

    same_reviewer = reviewer.post(f"{BASE}/dpia/{body['id']}/decision", json={"decision": "approved"})
    assert same_reviewer.status_code == 403

    approver = _login("dpia-approver@hispanshield.eu", "Dp1a-Approver-Pass!")
    approved = approver.post(
        f"{BASE}/dpia/{body['id']}/decision",
        json={
            "decision": "approved",
            "expires_at": (datetime.now(UTC) + timedelta(days=365)).isoformat(),
        },
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    assert approved.json()["approved_by"] == "dpia-approver@hispanshield.eu"
    assert approved.json()["expired"] is False


def test_evidence_expiry_and_gaps(seeded, auth_client: TestClient, db) -> None:
    framework = ComplianceFramework(code="NIS2", name="NIS2", version="2026")
    db.add(framework)
    db.flush()
    control = ComplianceControl(
        framework_id=framework.id,
        control_id="NIS2-1",
        title="Risk management",
        description="Risk measures",
    )
    db.add(control)
    db.flush()
    assessment = ComplianceAssessment(
        org_id=seeded["org"].id,
        framework_id=framework.id,
        framework_version="2026",
        status="in_progress",
    )
    db.add(assessment)
    db.flush()
    status_row = ComplianceControlStatus(assessment_id=assessment.id, control_id=control.id, status="partial")
    db.add(status_row)
    db.flush()
    evidence = Evidence(
        org_id=seeded["org"].id,
        kind="document",
        title="Risk report",
        sha256="a" * 64,
        storage_path="risk.pdf",
    )
    db.add(evidence)
    db.flush()
    link = ControlEvidenceLink(
        org_id=seeded["org"].id,
        control_status_id=status_row.id,
        evidence_id=evidence.id,
        verified=False,
        expires_at=utcnow() - timedelta(days=1),
    )
    db.add(link)
    db.commit()

    expired = auth_client.get(f"{BASE}/evidence-expiry", params={"status": "expired"}).json()
    assert len(expired) == 1
    assert expired[0]["control_code"] == "NIS2-1"
    assert expired[0]["status"] == "expired"

    verified = auth_client.post(
        f"{BASE}/evidence-links/{link.id}/verify",
        json={"verified": True, "expires_at": (utcnow() + timedelta(days=5)).isoformat()},
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["status"] == "expiring_soon"

    gaps = auth_client.get(f"{BASE}/assessments/{assessment.id}/evidence-gaps").json()
    assert gaps["controls_without_evidence"] == 0
    assert gaps["expiring_links"] == 1

    summary = auth_client.get(f"{BASE}/intel/summary").json()
    assert summary["evidence_expiring_soon"] == 1
    assert summary["nis2_total"] == 0


def test_compliance_intel_is_tenant_isolated(seeded, auth_client: TestClient, db) -> None:
    incident = _incident(auth_client)
    tracker = auth_client.post(f"{BASE}/nis2/notifications", json={"incident_id": incident["id"]}).json()

    other_org = Organization(slug="compliance-other", name="Compliance Other", kind="private")
    db.add(other_org)
    db.flush()
    user = User(
        email="compliance-other@hispanshield.eu",
        full_name="Compliance Other Admin",
        password_hash=hash_password("C0mpl1ance-Other-Pass!2026"),
        status="active",
    )
    db.add(user)
    db.flush()
    db.add(Membership(org_id=other_org.id, user_id=user.id, role="org_admin", status="active"))
    db.commit()

    other = _login("compliance-other@hispanshield.eu", "C0mpl1ance-Other-Pass!2026")
    assert other.get(f"{BASE}/nis2/notifications/{tracker['id']}").status_code == 404
    assert other.get(f"{BASE}/nis2/notifications").json()["items"] == []
    assert other.get(f"{BASE}/intel/summary").json()["nis2_total"] == 0
    assert other.get(f"{BASE}/ropa").json()["items"] == []
