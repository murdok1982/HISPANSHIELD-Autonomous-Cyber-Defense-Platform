"""Trust center: external checkpoint anchoring, verification and build provenance."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.crypto import hash_password
from app.main import app
from app.models.core import AuditCheckpoint, Membership, Organization, User
from app.modules.trust import service
from tests.conftest import login

BASE = "/api/v1/trust"


def _checkpoint(client: TestClient) -> dict:
    response = client.post("/api/v1/organizations/current/audit/checkpoints")
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["created"] is True, body
    return body


def _anchor(
    client: TestClient, checkpoint_id: str, payload_sha256: str, external_id: str = "worm://bucket/2026/1"
) -> dict:
    response = client.post(
        f"{BASE}/anchors",
        json={
            "checkpoint_id": checkpoint_id,
            "anchor_type": "worm",
            "external_id": external_id,
            "payload_sha256": payload_sha256,
            "note": "exported to WORM bucket",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_checkpoint_is_exported_and_anchored(seeded, auth_client: TestClient, db, monkeypatch) -> None:
    monkeypatch.setattr(settings, "audit_hmac_key", "a" * 32)
    monkeypatch.setattr(settings, "audit_hmac_key_id", "k-test")
    checkpoint = _checkpoint(auth_client)

    export = auth_client.get(f"{BASE}/checkpoints/{checkpoint['id']}/export")
    assert export.status_code == 200, export.text
    payload = export.json()
    assert payload["format"] == "hispanshield-audit-checkpoint-v1"
    assert payload["key_id"] == "k-test"
    assert payload["payload_sha256"] == service.export_payload(db.get(AuditCheckpoint, checkpoint["id"])).payload_sha256

    anchor = _anchor(auth_client, checkpoint["id"], payload["payload_sha256"])
    assert anchor["status"] == "recorded"

    verified = auth_client.post(
        f"{BASE}/anchors/{anchor['id']}/verify",
        json={"payload_sha256": payload["payload_sha256"]},
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["status"] == "verified"
    assert verified.json()["verified_by"]

    summary = auth_client.get(f"{BASE}/summary").json()
    assert summary["audit"]["chain_valid"] is True
    assert summary["audit"]["checkpoints"] == 1
    assert summary["audit"]["anchors"] == 1
    assert summary["audit"]["verified_anchors"] == 1
    assert summary["audit"]["hmac_configured"] is True
    assert summary["audit"]["key_id"] == "k-test"
    assert summary["build"]["migration_current"] == summary["build"]["migration_head"]
    assert summary["build"]["mounted_domains"] >= 20


def test_wrong_anchor_hash_is_rejected_and_verification_reports_mismatch(
    seeded, auth_client: TestClient, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "audit_hmac_key", "b" * 32)
    checkpoint = _checkpoint(auth_client)
    payload = auth_client.get(f"{BASE}/checkpoints/{checkpoint['id']}/export").json()

    wrong = auth_client.post(
        f"{BASE}/anchors",
        json={
            "checkpoint_id": checkpoint["id"],
            "anchor_type": "file",
            "external_id": "file:///vault/cp.json",
            "payload_sha256": "0" * 64,
        },
    )
    assert wrong.status_code == 422

    anchor = _anchor(auth_client, checkpoint["id"], payload["payload_sha256"], external_id="file:///vault/cp.json")
    mismatch = auth_client.post(f"{BASE}/anchors/{anchor['id']}/verify", json={"payload_sha256": "f" * 64})
    assert mismatch.status_code == 200
    assert mismatch.json()["status"] == "mismatch"


def test_tampered_checkpoint_fails_anchor_verification(seeded, auth_client: TestClient, db, monkeypatch) -> None:
    monkeypatch.setattr(settings, "audit_hmac_key", "c" * 32)
    checkpoint = _checkpoint(auth_client)
    payload = auth_client.get(f"{BASE}/checkpoints/{checkpoint['id']}/export").json()
    anchor = _anchor(auth_client, checkpoint["id"], payload["payload_sha256"])

    record = db.get(AuditCheckpoint, checkpoint["id"])
    record.signature = "0" * 64
    db.commit()

    failed = auth_client.post(
        f"{BASE}/anchors/{anchor['id']}/verify",
        json={"payload_sha256": payload["payload_sha256"]},
    )
    assert failed.status_code == 200
    assert failed.json()["status"] == "failed"


def test_without_hmac_key_checkpoint_is_not_created(seeded, auth_client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(settings, "audit_hmac_key", "")
    response = auth_client.post("/api/v1/organizations/current/audit/checkpoints")
    assert response.status_code == 201
    assert response.json()["created"] is False
    summary = auth_client.get(f"{BASE}/summary").json()
    assert summary["audit"]["hmac_configured"] is False


def test_trust_anchors_are_tenant_isolated(seeded, auth_client: TestClient, db, monkeypatch) -> None:
    monkeypatch.setattr(settings, "audit_hmac_key", "d" * 32)
    checkpoint = _checkpoint(auth_client)
    payload = auth_client.get(f"{BASE}/checkpoints/{checkpoint['id']}/export").json()
    anchor = _anchor(auth_client, checkpoint["id"], payload["payload_sha256"])

    other_org = Organization(slug="trust-other", name="Trust Other", kind="private")
    db.add(other_org)
    db.flush()
    user = User(
        email="trust-other@hispanshield.eu",
        full_name="Trust Other Admin",
        password_hash=hash_password("Tru5t-Other-Pass!2026"),
        status="active",
    )
    db.add(user)
    db.flush()
    db.add(Membership(org_id=other_org.id, user_id=user.id, role="org_admin", status="active"))
    db.commit()

    other = TestClient(app)
    login(other, email="trust-other@hispanshield.eu", password="Tru5t-Other-Pass!2026")
    assert other.get(f"{BASE}/checkpoints/{checkpoint['id']}/export").status_code == 404
    assert other.get(f"{BASE}/anchors").json() == []
    assert (
        other.post(
            f"{BASE}/anchors/{anchor['id']}/verify",
            json={"payload_sha256": payload["payload_sha256"]},
        ).status_code
        == 404
    )
