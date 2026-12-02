#!/usr/bin/env python3
"""Reproducible baseline benchmark for HISPANSHIELD (5k events by default).

The benchmark creates a temporary organization, writes synthetic security
events and a small knowledge graph, measures query latency percentiles, then
deletes the organization (cascade). It never touches other tenants.

Usage:
    HS_DATABASE_URL=... python3 scripts/benchmark_baseline.py --events 5000
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert

from app.core.db import SessionLocal
from app.models.assets import Asset
from app.models.core import Organization
from app.models.events import SecurityEvent
from app.modules.graph import service as graph_service
from app.modules.graph.schemas import EntityCreate, RelationshipCreate

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / ".factory" / "EVIDENCE" / "performance"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((pct / 100) * (len(ordered) - 1))))
    return round(ordered[index], 3)


def _timed(callable_, repeats: int = 20) -> dict[str, float]:
    samples: list[float] = []
    for _ in range(repeats):
        started = time.perf_counter()
        callable_()
        samples.append((time.perf_counter() - started) * 1000)
    return {
        "p50_ms": _percentile(samples, 50),
        "p95_ms": _percentile(samples, 95),
        "max_ms": round(max(samples), 3),
        "mean_ms": round(statistics.fmean(samples), 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--events", type=int, default=5000)
    parser.add_argument("--entities", type=int, default=500)
    parser.add_argument("--repeats", type=int, default=20)
    args = parser.parse_args()
    events_target = max(100, min(args.events, 100_000))
    entities_target = max(50, min(args.entities, 5000))

    db = SessionLocal()
    org = Organization(
        id=uuid.uuid4(),
        slug=f"bench-{uuid.uuid4().hex[:10]}",
        name="Benchmark Organisation",
        kind="private",
    )
    db.add(org)
    db.flush()
    org_id = org.id
    result: dict = {
        "generated_at": datetime.now(UTC).isoformat(),
        "events_target": events_target,
        "entities_target": entities_target,
        "database": "PostgreSQL (local)",
    }
    try:
        started = time.perf_counter()
        batch: list[dict] = []
        inserted = 0
        for index in range(events_target):
            batch.append(
                {
                    "org_id": org_id,
                    "event_uid": uuid.uuid4().hex,
                    "occurred_at": datetime.now(UTC) - timedelta(seconds=index),
                    "class_uid": 6003,
                    "class_name": "Network Activity",
                    "severity_id": (index % 5) + 1,
                    "message": f"synthetic event {index} failed login from 10.0.{index % 256}.{(index * 7) % 256}",
                    "src_ip": f"10.0.{index % 256}.{(index * 7) % 256}",
                    "raw": {},
                    "normalized": {},
                }
            )
            if len(batch) >= 500:
                db.execute(insert(SecurityEvent), batch)
                inserted += len(batch)
                batch.clear()
        if batch:
            db.execute(insert(SecurityEvent), batch)
            inserted += len(batch)
        db.commit()
        insert_seconds = time.perf_counter() - started
        result["insert"] = {
            "events": inserted,
            "seconds": round(insert_seconds, 3),
            "events_per_second": round(inserted / insert_seconds, 1),
        }

        result["queries"] = {
            "count_by_org": _timed(
                lambda: db.execute(
                    select(func.count())
                    .select_from(SecurityEvent)
                    .where(SecurityEvent.org_id == org_id)
                ).scalar_one(),
                args.repeats,
            ),
            "recent_50": _timed(
                lambda: db.execute(
                    select(SecurityEvent)
                    .where(SecurityEvent.org_id == org_id)
                    .order_by(SecurityEvent.occurred_at.desc())
                    .limit(50)
                )
                .scalars()
                .all(),
                args.repeats,
            ),
            "severity_aggregation": _timed(
                lambda: db.execute(
                    select(SecurityEvent.severity_id, func.count())
                    .where(SecurityEvent.org_id == org_id)
                    .group_by(SecurityEvent.severity_id)
                ).all(),
                args.repeats,
            ),
            "ilike_search": _timed(
                lambda: db.execute(
                    select(SecurityEvent)
                    .where(
                        SecurityEvent.org_id == org_id,
                        SecurityEvent.message.ilike("%failed login%"),
                    )
                    .limit(50)
                )
                .scalars()
                .all(),
                args.repeats,
            ),
        }

        started = time.perf_counter()
        entities: list[uuid.UUID] = []
        for index in range(entities_target):
            asset_id = uuid.uuid4()
            db.add(
                Asset(
                    id=asset_id,
                    org_id=org_id,
                    asset_key=f"bench-{index}",
                    name=f"Bench asset {index}",
                    kind="host",
                    criticality=(index % 5) + 1,
                )
            )
            db.flush()
            entity, _created, _updated = graph_service.upsert_entity(
                db,
                org_id,
                EntityCreate(
                    entity_type="asset",
                    entity_key=f"asset:{asset_id}",
                    label=f"Bench asset {index}",
                    properties={
                        "criticality_label": "high" if index % 5 >= 3 else "low"
                    },
                    confidence=0.9,
                ),
            )
            entities.append(entity.id)
        relationships = 0
        for index in range(entities_target - 1):
            graph_service.upsert_relationship(
                db,
                org_id,
                RelationshipCreate(
                    source_entity_id=entities[index],
                    target_entity_id=entities[index + 1],
                    relation_type="CONNECTS_TO",
                    confidence=0.8,
                    evidence_refs=[{"type": "benchmark"}],
                ),
            )
            relationships += 1
        db.commit()
        graph_seconds = time.perf_counter() - started
        result["graph_build"] = {
            "entities": len(entities),
            "relationships": relationships,
            "seconds": round(graph_seconds, 3),
            "pairs_per_second": round(relationships / graph_seconds, 1)
            if graph_seconds
            else 0,
        }
        result["graph_queries"] = {
            "traverse_depth_2": _timed(
                lambda: graph_service.traverse(
                    db,
                    org_id,
                    entity_id=entities[0],
                    depth=2,
                    direction="out",
                    relation_types=["CONNECTS_TO"],
                    min_confidence=0.0,
                    as_of=None,
                    max_nodes=300,
                ),
                max(5, args.repeats // 2),
            ),
            "stats": _timed(lambda: graph_service.stats(db, org_id), args.repeats),
        }
    finally:
        db.execute(text("DELETE FROM organizations WHERE id = :id"), {"id": org_id})
        db.commit()
        db.close()

    EVIDENCE.mkdir(parents=True, exist_ok=True)
    output = EVIDENCE / "baseline.json"
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
