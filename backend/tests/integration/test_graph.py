"""Knowledge graph: temporal validity, versioning, conflicts, projection and tenancy."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.crypto import hash_password
from app.models.core import AuditRecord, Membership, Organization, User
from app.models.knowledge import KnowledgeEntity, KnowledgeRelationship
from tests.conftest import login


def _entity(client: TestClient, key: str, *, entity_type: str = "asset", **overrides) -> dict:
    payload = {
        "entity_type": entity_type,
        "entity_key": key,
        "label": f"Entity {key}",
        "properties": {"criticality": 3},
        "confidence": 0.8,
        "provenance": {"source": "test", "method": "pytest"},
    }
    payload.update(overrides)
    response = client.post("/api/v1/graph/entities", json=payload)
    assert response.status_code in {200, 201}, response.text
    return response.json()


def _rel(client: TestClient, source: str, target: str, relation: str = "CONNECTS_TO", **overrides) -> dict:
    payload = {
        "source_entity_id": source,
        "target_entity_id": target,
        "relation_type": relation,
        "confidence": 0.7,
        "provenance": {"source": "test"},
        "properties": {"port": 443},
        "evidence_refs": [{"type": "event", "id": "1"}],
    }
    payload.update(overrides)
    response = client.post("/api/v1/graph/relationships", json=payload)
    assert response.status_code in {200, 201}, response.text
    return response.json()


def test_entity_upsert_is_idempotent_and_revisioned(auth_client: TestClient, db) -> None:
    first = _entity(auth_client, "asset:alpha", label="Alpha")
    second = _entity(auth_client, "asset:alpha", label="Alpha")
    assert second["id"] == first["id"]
    assert second["revision"] == 1

    third = _entity(auth_client, "asset:alpha", label="Alpha renamed", confidence=0.95)
    assert third["revision"] == 2

    detail = auth_client.get(f"/api/v1/graph/entities/{first['id']}")
    assert detail.status_code == 200, detail.text
    body = detail.json()
    assert body["label"] == "Alpha renamed"
    assert len(body["revisions"]) == 1
    assert body["revisions"][0]["label"] == "Alpha"

    audit = db.execute(select(AuditRecord).where(AuditRecord.action == "graph.entity.upsert")).scalars().all()
    assert len(audit) >= 3


def test_relationship_versioning_preserves_history(auth_client: TestClient, db) -> None:
    alpha = _entity(auth_client, "asset:alpha")
    beta = _entity(auth_client, "asset:beta")

    created = _rel(auth_client, alpha["id"], beta["id"])
    assert created["version"] == 1
    assert created["valid_to"] is None

    repeated = _rel(auth_client, alpha["id"], beta["id"])
    assert repeated["id"] == created["id"]
    assert repeated["version"] == 1

    changed = _rel(
        auth_client,
        alpha["id"],
        beta["id"],
        evidence_refs=[{"type": "event", "id": "2"}],
        properties={"port": 8443},
    )
    assert changed["id"] != created["id"]
    assert changed["version"] == 2
    assert changed["supersedes_id"] == created["id"]

    rows = list(db.execute(select(KnowledgeRelationship).order_by(KnowledgeRelationship.version)).scalars())
    assert len(rows) == 2
    assert rows[0].valid_to is not None
    assert rows[1].valid_to is None


def test_traversal_respects_depth_relations_and_as_of(auth_client: TestClient) -> None:
    alpha = _entity(auth_client, "asset:trav-a")
    beta = _entity(auth_client, "asset:trav-b")
    gamma = _entity(auth_client, "vulnerability:CVE-2026-0001", entity_type="vulnerability")
    _rel(auth_client, alpha["id"], beta["id"], "CONNECTS_TO")
    _rel(auth_client, beta["id"], gamma["id"], "AFFECTS")

    response = auth_client.post(
        "/api/v1/graph/traverse",
        json={"entity_id": alpha["id"], "depth": 2, "direction": "out", "max_nodes": 50},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert {node["entity_key"] for node in body["nodes"]} == {
        "asset:trav-a",
        "asset:trav-b",
        "vulnerability:CVE-2026-0001",
    }
    assert {edge["depth"] for edge in body["edges"]} == {1, 2}

    filtered = auth_client.post(
        "/api/v1/graph/traverse",
        json={
            "entity_id": alpha["id"],
            "depth": 2,
            "direction": "out",
            "relation_types": ["CONNECTS_TO"],
        },
    ).json()
    assert {node["entity_key"] for node in filtered["nodes"]} == {"asset:trav-a", "asset:trav-b"}

    past = (datetime.now(UTC) - timedelta(days=2)).isoformat()
    historical = auth_client.post(
        "/api/v1/graph/traverse",
        json={"entity_id": alpha["id"], "depth": 2, "direction": "out", "as_of": past},
    ).json()
    assert len(historical["nodes"]) == 1
    assert historical["edges"] == []


def test_contradictions_detect_asserted_and_denied_claims(auth_client: TestClient) -> None:
    alpha = _entity(auth_client, "asset:conflict-a")
    beta = _entity(auth_client, "asset:conflict-b")
    _rel(auth_client, alpha["id"], beta["id"], "CONNECTS_TO", polarity="asserts")
    _rel(auth_client, alpha["id"], beta["id"], "CONNECTS_TO", polarity="denies", confidence=0.6)

    response = auth_client.get("/api/v1/graph/contradictions")
    assert response.status_code == 200, response.text
    rows = response.json()
    assert len(rows) == 1
    assert rows[0]["relation_type"] == "CONNECTS_TO"
    assert rows[0]["assert_confidence"] == 0.7

    stats = auth_client.get("/api/v1/graph/stats").json()
    assert stats["contradictions"] == 1
    assert stats["entities"] == 2


def test_projection_and_attack_paths(auth_client: TestClient) -> None:
    low = auth_client.post(
        "/api/v1/assets",
        json={"asset_key": "edge-web", "name": "Edge web", "kind": "host", "criticality": 2},
    )
    assert low.status_code == 201, low.text
    critical = auth_client.post(
        "/api/v1/assets",
        json={"asset_key": "core-db", "name": "Core database", "kind": "host", "criticality": 5},
    )
    assert critical.status_code == 201, critical.text
    low_id = low.json()["id"]
    critical_id = critical.json()["id"]

    vulnerability = auth_client.post(
        "/api/v1/vulnerabilities",
        json={
            "asset_id": low_id,
            "cve_id": "CVE-2026-1234",
            "title": "Remote code execution",
            "cvss_score": 9.8,
            "kev": True,
        },
    )
    assert vulnerability.status_code == 201, vulnerability.text
    incident = auth_client.post(
        "/api/v1/incidents",
        json={
            "title": "Lateral movement detected",
            "severity": "high",
            "affected_asset_ids": [low_id],
        },
    )
    assert incident.status_code == 201, incident.text

    projected = auth_client.post(
        "/api/v1/graph/project",
        json={"sources": ["assets", "vulnerabilities", "incidents"], "limit": 100},
    )
    assert projected.status_code == 200, projected.text
    body = projected.json()
    assert body["entities_created"] >= 4
    assert body["relationships_created"] >= 2
    assert body["per_source"]["assets"] == 2
    assert body["per_source"]["vulnerabilities"] == 1
    assert body["per_source"]["incidents"] == 1

    entities = auth_client.get("/api/v1/graph/entities?page_size=100").json()["items"]
    by_key = {item["entity_key"]: item for item in entities}
    assert "asset:" + low_id in by_key
    assert "asset:" + critical_id in by_key
    assert "cve:CVE-2026-1234" in by_key

    link = _rel(auth_client, by_key["asset:" + low_id]["id"], by_key["asset:" + critical_id]["id"])
    assert link["relation_type"] == "CONNECTS_TO"

    paths = auth_client.get(
        "/api/v1/graph/attack-paths",
        params={"start_entity_id": by_key["asset:" + low_id]["id"], "max_depth": 3},
    )
    assert paths.status_code == 200, paths.text
    rows = paths.json()
    assert len(rows) == 1
    assert rows[0]["target_entity_id"] == by_key["asset:" + critical_id]["id"]
    assert rows[0]["relation_types"] == ["CONNECTS_TO"]


def test_merge_repoints_relationships_and_is_traceable(auth_client: TestClient) -> None:
    duplicate = _entity(auth_client, "asset:duplicate")
    canonical = _entity(auth_client, "asset:canonical")
    other = _entity(auth_client, "asset:neighbour")
    _rel(auth_client, duplicate["id"], other["id"], "CONNECTS_TO")

    merged = auth_client.post(
        "/api/v1/graph/entities/merge",
        json={
            "source_entity_id": duplicate["id"],
            "target_entity_id": canonical["id"],
            "alias_type": "hostname",
            "alias_value": "duplicate.corp.local",
            "evidence": {"matched": ["ip:10.0.0.5"]},
            "reason": "Same hostname and IP observed by two collectors",
        },
    )
    assert merged.status_code == 200, merged.text

    detail = auth_client.get(f"/api/v1/graph/entities/{canonical['id']}").json()
    assert any(alias["alias_value"] == "duplicate.corp.local" for alias in detail["aliases"])
    assert any(
        rel["source_entity_id"] == canonical["id"] and rel["target_entity_id"] == other["id"]
        for rel in detail["relationships"]
    )
    source_detail = auth_client.get(f"/api/v1/graph/entities/{duplicate['id']}").json()
    assert source_detail["valid_to"] is not None
    assert source_detail["properties"]["merged_into"] == canonical["id"]


def test_graph_is_tenant_isolated(seeded, auth_client: TestClient, db) -> None:
    entity = _entity(auth_client, "asset:private")

    other_org = Organization(slug="graph-other", name="Graph Other", kind="private")
    db.add(other_org)
    db.flush()
    user = User(
        email="graph-other@hispanshield.eu",
        full_name="Graph Other Admin",
        password_hash=hash_password("Gr4ph-Other-Pass!2026"),
        status="active",
    )
    db.add(user)
    db.flush()
    db.add(Membership(org_id=other_org.id, user_id=user.id, role="org_admin", status="active"))
    db.commit()

    other = TestClient(auth_client.app)
    login(other, email="graph-other@hispanshield.eu", password="Gr4ph-Other-Pass!2026")
    assert other.get(f"/api/v1/graph/entities/{entity['id']}").status_code == 404
    assert other.get("/api/v1/graph/entities").json()["items"] == []
    assert other.get("/api/v1/graph/stats").json()["entities"] == 0
    count = db.execute(select(KnowledgeEntity).where(KnowledgeEntity.entity_key == "asset:private")).scalars().all()
    assert len(count) == 1
