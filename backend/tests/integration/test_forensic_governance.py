"""Forensic governance: legal holds, signed manifests, tamper and drift detection."""

from __future__ import annotations

import hashlib

from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.crypto import hash_password
from app.core.db import utcnow
from app.core.errors import Conflict
from app.main import app
from app.models.core import Membership, Organization, User
from app.models.incidents import Evidence, Incident
from app.modules.forensics import governance, service
from tests.conftest import login

BASE = "/api/v1/forensics"


def _case(db, org_id, ref: str = "CASE-GOV-1") -> Incident:
    incident = Incident(
        org_id=org_id,
        ref=ref,
        title="Governance case",
        description="evidence preserved",
        severity="high",
        status="investigating",
        detected_at=utcnow(),
    )
    db.add(incident)
    db.commit()
    return incident


def _evidence(
    db, org_id, incident: Incident, tmp_path, name: str = "gov.log", content: bytes = b"evidence"
) -> Evidence:
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    evidence = Evidence(
        org_id=org_id,
        incident_id=incident.id,
        kind="log",
        title=name,
        sha256=hashlib.sha256(content).hexdigest(),
        storage_path=name,
        content_type="text/plain",
        size_bytes=len(content),
        collected_by="responder@example.eu",
        chain_of_custody=[{"at": utcnow().isoformat(), "action": "collected", "actor": "responder"}],
    )
    db.add(evidence)
    db.commit()
    return evidence


def _hold(client: TestClient, incident: Incident) -> dict:
    response = client.post(
        f"{BASE}/legal-holds",
        json={
            "scope": "case",
            "incident_id": str(incident.id),
            "reason": "Regulatory preservation request",
            "authority": "DPA",
            "reference": "HOLD-2026-1",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_case_legal_hold_is_exposed_and_released(seeded, auth_client: TestClient, db) -> None:
    incident = _case(db, seeded["org"].id)
    hold = _hold(auth_client, incident)
    assert hold["status"] == "active"

    detail = auth_client.get(f"{BASE}/cases/{incident.id}").json()
    assert detail["legal_hold"] is True

    duplicate = auth_client.post(
        f"{BASE}/legal-holds",
        json={
            "scope": "case",
            "incident_id": str(incident.id),
            "reason": "second hold",
        },
    )
    assert duplicate.status_code == 409

    released = auth_client.post(
        f"{BASE}/legal-holds/{hold['id']}/release",
        json={"reason": "Authority released the preservation order"},
    )
    assert released.status_code == 200, released.text
    assert released.json()["status"] == "released"
    assert auth_client.get(f"{BASE}/cases/{incident.id}").json()["legal_hold"] is False

    again = auth_client.post(f"{BASE}/legal-holds/{hold['id']}/release", json={"reason": "already released"})
    assert again.status_code == 409


def test_unsigned_manifest_verifies_and_detects_file_drift(
    seeded, auth_client: TestClient, db, tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(service, "EVIDENCE_ROOT", tmp_path.resolve())
    monkeypatch.setattr(settings, "audit_hmac_key", "")
    incident = _case(db, seeded["org"].id, ref="CASE-GOV-2")
    evidence = _evidence(db, seeded["org"].id, incident, tmp_path, name="manifest.log")

    created = auth_client.post(f"{BASE}/cases/{incident.id}/manifests")
    assert created.status_code == 201, created.text
    manifest = created.json()
    assert manifest["signature"] is None
    assert manifest["evidence_count"] == 1
    assert manifest["manifest"]["counts"]["verified"] == 1

    verified = auth_client.post(f"{BASE}/manifests/{manifest['id']}/verify").json()
    assert verified["status"] == "unsigned"
    assert verified["manifest_hash_valid"] is True
    assert verified["signature_valid"] is None
    assert verified["evidence_matches"] is True

    (tmp_path / evidence.storage_path).write_bytes(b"tampered content")
    drift = auth_client.post(f"{BASE}/manifests/{manifest['id']}/verify").json()
    assert drift["status"] == "evidence_drift"
    assert drift["evidence_matches"] is False
    assert drift["drift"][0]["status"] == "mismatch"


def test_signed_manifest_detects_manifest_and_signature_tampering(
    seeded, auth_client: TestClient, db, tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(service, "EVIDENCE_ROOT", tmp_path.resolve())
    monkeypatch.setattr(settings, "audit_hmac_key", "k" * 32)
    monkeypatch.setattr(settings, "audit_hmac_key_id", "test-key")
    incident = _case(db, seeded["org"].id, ref="CASE-GOV-3")
    _evidence(db, seeded["org"].id, incident, tmp_path, name="signed.log")

    created = auth_client.post(f"{BASE}/cases/{incident.id}/manifests").json()
    assert created["signature"]
    assert created["key_id"] == "test-key"
    verified = auth_client.post(f"{BASE}/manifests/{created['id']}/verify").json()
    assert verified["status"] == "verified"
    assert verified["signature_valid"] is True

    from app.models.forensics import EvidenceManifest

    record = db.get(EvidenceManifest, created["id"])
    record.manifest = {**record.manifest, "case": {**record.manifest["case"], "title": "tampered"}}
    db.commit()
    tampered = auth_client.post(f"{BASE}/manifests/{created['id']}/verify").json()
    assert tampered["status"] == "manifest_tampered"
    assert tampered["manifest_hash_valid"] is False

    record = db.get(EvidenceManifest, created["id"])
    record.manifest = {**record.manifest, "case": {**record.manifest["case"], "title": "Governance case"}}
    record.sha256 = hashlib.sha256(
        __import__("json").dumps(record.manifest, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()
    record.signature = "0" * 64
    db.commit()
    forged = auth_client.post(f"{BASE}/manifests/{created['id']}/verify").json()
    assert forged["status"] == "signature_invalid"
    assert forged["signature_valid"] is False


def test_legal_hold_blocks_destructive_service_calls(
    seeded, auth_client: TestClient, db, tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(service, "EVIDENCE_ROOT", tmp_path.resolve())
    incident = _case(db, seeded["org"].id, ref="CASE-GOV-4")
    evidence = _evidence(db, seeded["org"].id, incident, tmp_path, name="held.log")
    _hold(auth_client, incident)
    try:
        governance.assert_not_on_hold(db, seeded["org"].id, incident_id=incident.id)
    except Conflict:
        pass
    else:  # pragma: no cover
        raise AssertionError("Case hold did not block destructive operation")
    try:
        governance.assert_not_on_hold(db, seeded["org"].id, evidence_id=evidence.id)
    except Conflict:
        pass
    else:  # pragma: no cover
        raise AssertionError("Evidence under case hold was not protected")


def test_forensic_governance_is_tenant_isolated(seeded, auth_client: TestClient, db, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(service, "EVIDENCE_ROOT", tmp_path.resolve())
    incident = _case(db, seeded["org"].id, ref="CASE-GOV-5")
    _evidence(db, seeded["org"].id, incident, tmp_path, name="isolated.log")
    manifest = auth_client.post(f"{BASE}/cases/{incident.id}/manifests").json()

    other_org = Organization(slug="forensics-other", name="Forensics Other", kind="private")
    db.add(other_org)
    db.flush()
    user = User(
        email="forensics-other@hispanshield.eu",
        full_name="Forensics Other Admin",
        password_hash=hash_password("F0rens1cs-Other-Pass!2026"),
        status="active",
    )
    db.add(user)
    db.flush()
    db.add(Membership(org_id=other_org.id, user_id=user.id, role="org_admin", status="active"))
    db.commit()

    other = TestClient(app)
    login(other, email="forensics-other@hispanshield.eu", password="F0rens1cs-Other-Pass!2026")
    assert other.get(f"{BASE}/manifests/{manifest['id']}").status_code == 404
    assert other.post(f"{BASE}/manifests/{manifest['id']}/verify").status_code == 404
    assert other.get(f"{BASE}/cases/{incident.id}").status_code == 404
