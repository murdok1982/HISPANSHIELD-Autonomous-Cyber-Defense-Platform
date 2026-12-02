"""Evidence reasoning: grounding, independent review, citations and contradictions."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from app.core.crypto import hash_password
from app.main import app
from app.models.core import Membership, Organization, User
from tests.conftest import login

REVIEWER_EMAIL = "reasoning-reviewer@hispanshield.eu"
REVIEWER_PASSWORD = "Revi3wer-Str0ng-Pass!"


def _add_reviewer(client: TestClient) -> None:
    response = client.post(
        "/api/v1/organizations/current/members",
        json={
            "email": REVIEWER_EMAIL,
            "full_name": "Reasoning Reviewer",
            "role": "soc_manager",
            "password": REVIEWER_PASSWORD,
        },
    )
    assert response.status_code == 201, response.text


def _reviewer() -> TestClient:
    client = TestClient(app)
    login(client, email=REVIEWER_EMAIL, password=REVIEWER_PASSWORD)
    return client


def _claim(client: TestClient, **overrides) -> dict:
    payload = {
        "subject_key": "host:dc-01",
        "statement": "The domain controller was compromised via SMB.",
        "claim_type": "fact",
        "confidence": 0.9,
    }
    payload.update(overrides)
    response = client.post("/api/v1/reasoning/claims", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def _evidence(client: TestClient, **overrides) -> dict:
    payload = {
        "kind": "event",
        "title": "SMB authentication event",
        "source_ref": "event:12345",
        "provenance": {"collector": "syslog", "collector_id": "edge-1"},
    }
    payload.update(overrides)
    response = client.post("/api/v1/reasoning/evidence", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def _link(client: TestClient, claim_id: str, evidence_id: str, relation: str = "supports") -> dict:
    response = client.post(
        f"/api/v1/reasoning/claims/{claim_id}/evidence",
        json={"evidence_id": evidence_id, "relation": relation, "strength": 0.8},
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_fact_requires_independent_review_and_supporting_evidence(auth_client: TestClient) -> None:
    _add_reviewer(auth_client)
    claim = _claim(auth_client)
    reviewer = _reviewer()

    own_review = auth_client.post(
        f"/api/v1/reasoning/claims/{claim['id']}/review",
        json={"decision": "accepted"},
    )
    assert own_review.status_code == 403

    unsupported = reviewer.post(
        f"/api/v1/reasoning/claims/{claim['id']}/review",
        json={"decision": "accepted"},
    )
    assert unsupported.status_code == 409
    assert unsupported.json()["error"]["code"] == "claim_not_grounded"

    evidence = _evidence(auth_client)
    link = _link(auth_client, claim["id"], evidence["id"])
    assert link["citation_valid"] is True

    grounded = auth_client.get(f"/api/v1/reasoning/claims/{claim['id']}/grounding").json()
    assert grounded["verdict"] == "supported"
    assert grounded["grounded"] is True
    assert grounded["support_count"] == 1

    accepted = reviewer.post(
        f"/api/v1/reasoning/claims/{claim['id']}/review",
        json={"decision": "accepted", "note": "Verified against raw event"},
    )
    assert accepted.status_code == 200, accepted.text
    body = accepted.json()
    assert body["status"] == "accepted"
    assert body["reviewed_by"] == REVIEWER_EMAIL


def test_refuting_evidence_forces_review_and_contradiction(auth_client: TestClient) -> None:
    _add_reviewer(auth_client)
    claim = _claim(auth_client, claim_type="inference")
    support = _evidence(auth_client, source_ref="event:1")
    refute = _evidence(auth_client, source_ref="event:2")
    _link(auth_client, claim["id"], support["id"], "supports")
    _link(auth_client, claim["id"], refute["id"], "refutes")

    detail = auth_client.get(f"/api/v1/reasoning/claims/{claim['id']}").json()
    assert detail["status"] == "needs_review"
    assert detail["grounding"]["verdict"] == "contradicted"
    assert detail["grounding"]["grounded"] is False

    reviewer = _reviewer()
    rejected_accept = reviewer.post(
        f"/api/v1/reasoning/claims/{claim['id']}/review",
        json={"decision": "accepted", "note": "try"},
    )
    assert rejected_accept.status_code == 409


def test_external_citations_require_https_and_hash(auth_client: TestClient) -> None:
    insecure = auth_client.post(
        "/api/v1/reasoning/evidence",
        json={
            "kind": "external",
            "title": "Blog",
            "source_ref": "http://example.com/report",
            "content_hash": "a" * 64,
        },
    )
    assert insecure.status_code == 422

    no_hash = auth_client.post(
        "/api/v1/reasoning/evidence",
        json={"kind": "external", "title": "Blog", "source_ref": "https://example.com/report"},
    )
    assert no_hash.status_code == 422

    valid = _evidence(
        auth_client,
        kind="external",
        title="Vendor advisory",
        source_ref="https://vendor.example.eu/advisory/1",
        content_hash="b" * 64,
        provenance={"retrieved_by": "collector"},
    )
    claim = _claim(auth_client, claim_type="hypothesis")
    link = _link(auth_client, claim["id"], valid["id"], "context")
    assert link["citation_valid"] is True


def test_citation_validation_flags_future_observations(auth_client: TestClient) -> None:
    claim = _claim(auth_client, claim_type="observed")
    future = _evidence(
        auth_client,
        source_ref="event:future",
        observed_at=(datetime.now(UTC) + timedelta(days=1)).isoformat(),
    )
    link = _link(auth_client, claim["id"], future["id"])
    assert link["citation_valid"] is False

    result = auth_client.post("/api/v1/reasoning/validate-citations").json()
    assert result["checked"] >= 1
    assert result["invalid"] >= 1
    assert any(item["issue"] == "observation_in_the_future" for item in result["issues"])

    summary = auth_client.get("/api/v1/reasoning/summary").json()
    assert summary["invalid_citations"] >= 1
    assert summary["facts_without_evidence"] == 0


def test_opposing_claims_are_reported_as_contradictions(auth_client: TestClient) -> None:
    asserted = _claim(auth_client, subject_key="host:web-01", statement="Web server is patched.")
    denied = _claim(
        auth_client,
        subject_key="host:web-01",
        statement="Web server is not patched.",
        polarity="denies",
    )
    rows = auth_client.get("/api/v1/reasoning/contradictions").json()
    assert len(rows) == 1
    assert rows[0]["assert_claim_id"] == asserted["id"]
    assert rows[0]["deny_claim_id"] == denied["id"]


def test_claims_are_tenant_isolated(seeded, auth_client: TestClient, db) -> None:
    claim = _claim(auth_client, subject_key="asset:isolated")
    other_org = Organization(slug="reasoning-other", name="Reasoning Other", kind="private")
    db.add(other_org)
    db.flush()
    user = User(
        email="reasoning-other@hispanshield.eu",
        full_name="Reasoning Other Admin",
        password_hash=hash_password("Re4soning-Other-Pass!2026"),
        status="active",
    )
    db.add(user)
    db.flush()
    db.add(Membership(org_id=other_org.id, user_id=user.id, role="org_admin", status="active"))
    db.commit()

    other = TestClient(auth_client.app)
    login(other, email="reasoning-other@hispanshield.eu", password="Re4soning-Other-Pass!2026")
    assert other.get(f"/api/v1/reasoning/claims/{claim['id']}").status_code == 404
    assert other.get("/api/v1/reasoning/claims").json()["items"] == []
    assert other.get("/api/v1/reasoning/contradictions").json() == []
