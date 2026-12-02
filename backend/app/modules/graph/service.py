"""Temporal knowledge graph service: idempotent upserts, traversal and conflicts.

All writes are tenant scoped and idempotent. Relationships are never silently
overwritten: a material change closes the previous version (``valid_to``) and
appends a new row that points to its predecessor. This keeps an auditable
history and lets ``as_of`` queries reconstruct past state.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session, aliased

from app.core.db import utcnow
from app.core.errors import Conflict, NotFound, ValidationFailure
from app.models.assets import Asset, Vulnerability
from app.models.incidents import Incident
from app.models.knowledge import (
    KnowledgeEntity,
    KnowledgeEntityAlias,
    KnowledgeEntityRevision,
    KnowledgeRelationship,
)
from app.models.ti import ThreatIndicator
from app.modules.graph.schemas import (
    AttackPathOut,
    ContradictionOut,
    EntityCreate,
    EntityDetailOut,
    EntityPatch,
    GraphStatsOut,
    MergeRequest,
    ProjectionRequest,
    ProjectionResult,
    RelationshipCreate,
    RelationshipPatch,
    TraversalEdge,
    TraversalResponse,
)

MAX_EVIDENCE_REFS = 50
MAX_TRAVERSAL_EDGES = 5000
MAX_ATTACK_PATHS = 20
ATTACK_RELATIONS = ("EXPOSES", "AFFECTS", "CONNECTS_TO", "DEPENDS_ON", "ASSOCIATED_WITH")
CRITICAL_LEVELS = {"high", "critical"}


def _criticality_label(value: int) -> str:
    if value >= 5:
        return "critical"
    if value == 4:
        return "high"
    if value == 3:
        return "medium"
    return "low"


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=utcnow().tzinfo)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _entity_material(label: str, properties: dict[str, Any], confidence: float) -> str:
    return _canonical({"label": label, "properties": properties, "confidence": round(confidence, 6)})


def _relationship_material(
    payload: RelationshipCreate,
    evidence_refs: list[dict[str, Any]],
    valid_from: datetime,
    valid_to: datetime | None = None,
) -> str:
    return _canonical(
        {
            "properties": payload.properties,
            "provenance": payload.provenance,
            "evidence_refs": evidence_refs,
            "valid_from": valid_from.isoformat(),
            "valid_to": valid_to.isoformat() if valid_to else None,
            "note": payload.note,
            "confidence": round(payload.confidence, 6),
        }
    )


def _merge_evidence(existing: list[dict[str, Any]], incoming: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in [*(existing or []), *incoming]:
        key = _canonical(item)
        if key in seen:
            continue
        seen.add(key)
        merged.append(item)
        if len(merged) >= MAX_EVIDENCE_REFS:
            break
    return merged


def get_entity(db: Session, org_id: UUID, entity_id: UUID) -> KnowledgeEntity:
    entity = db.get(KnowledgeEntity, entity_id)
    if entity is None or entity.org_id != org_id:
        raise NotFound("Knowledge entity")
    return entity


def get_relationship(db: Session, org_id: UUID, relationship_id: UUID) -> KnowledgeRelationship:
    relationship = db.get(KnowledgeRelationship, relationship_id)
    if relationship is None or relationship.org_id != org_id:
        raise NotFound("Knowledge relationship")
    return relationship


def upsert_entity(
    db: Session,
    org_id: UUID,
    payload: EntityCreate,
    *,
    actor: str | None = None,
) -> tuple[KnowledgeEntity, bool, bool]:
    """Return ``(entity, created, updated)`` for an idempotent entity upsert."""
    entity = db.execute(
        select(KnowledgeEntity).where(
            KnowledgeEntity.org_id == org_id,
            KnowledgeEntity.entity_type == payload.entity_type,
            KnowledgeEntity.entity_key == payload.entity_key,
        )
    ).scalar_one_or_none()
    now = utcnow()
    valid_from = payload.valid_from or now
    if entity is None:
        entity = KnowledgeEntity(
            org_id=org_id,
            entity_type=payload.entity_type,
            entity_key=payload.entity_key,
            label=payload.label,
            properties=payload.properties,
            confidence=payload.confidence,
            provenance=payload.provenance,
            first_seen=now,
            last_seen=now,
            valid_from=valid_from,
            valid_to=payload.valid_to,
            created_by=actor,
        )
        db.add(entity)
        db.flush()
        return entity, True, False

    material_before = _entity_material(entity.label, entity.properties or {}, entity.confidence)
    material_after = _entity_material(payload.label, payload.properties, payload.confidence)
    changed = material_before != material_after
    if changed:
        db.add(
            KnowledgeEntityRevision(
                org_id=org_id,
                entity_id=entity.id,
                revision=entity.revision,
                label=entity.label,
                properties=entity.properties or {},
                confidence=entity.confidence,
                provenance=entity.provenance or {},
                superseded_at=now,
                created_by=actor,
            )
        )
        entity.revision += 1
        entity.label = payload.label
        entity.properties = payload.properties
        entity.confidence = payload.confidence
        entity.provenance = payload.provenance
    if payload.provenance and not changed:
        entity.provenance = payload.provenance
    entity.last_seen = now
    if payload.valid_to is not None:
        entity.valid_to = payload.valid_to
    if payload.valid_from is not None:
        entity.valid_from = payload.valid_from
    db.flush()
    return entity, False, changed


def update_entity(
    db: Session,
    org_id: UUID,
    entity_id: UUID,
    payload: EntityPatch,
    *,
    actor: str | None = None,
) -> KnowledgeEntity:
    entity = get_entity(db, org_id, entity_id)
    now = utcnow()
    label = payload.label if payload.label is not None else entity.label
    properties = payload.properties if payload.properties is not None else (entity.properties or {})
    confidence = payload.confidence if payload.confidence is not None else entity.confidence
    changed = _entity_material(entity.label, entity.properties or {}, entity.confidence) != _entity_material(
        label, properties, confidence
    )
    if changed:
        db.add(
            KnowledgeEntityRevision(
                org_id=org_id,
                entity_id=entity.id,
                revision=entity.revision,
                label=entity.label,
                properties=entity.properties or {},
                confidence=entity.confidence,
                provenance=entity.provenance or {},
                superseded_at=now,
                created_by=actor,
            )
        )
        entity.revision += 1
        entity.label = label
        entity.properties = properties
        entity.confidence = confidence
    if payload.provenance is not None:
        entity.provenance = payload.provenance
    if payload.valid_to is not None:
        if payload.valid_to <= _as_utc(entity.valid_from):
            raise ValidationFailure([{"field": "valid_to", "message": "valid_to must be after valid_from"}])
        entity.valid_to = payload.valid_to
    entity.last_seen = now
    db.flush()
    return entity


def upsert_relationship(
    db: Session,
    org_id: UUID,
    payload: RelationshipCreate,
    *,
    actor: str | None = None,
) -> tuple[KnowledgeRelationship, bool, bool]:
    """Return ``(relationship, created, versioned)``.

    Re-observing an identical claim refreshes ``last_seen`` instead of growing
    the table. A materially different claim closes the previous version and
    appends a new one.
    """
    source = get_entity(db, org_id, payload.source_entity_id)
    target = get_entity(db, org_id, payload.target_entity_id)
    if source.valid_to is not None and _as_utc(source.valid_to) <= utcnow():
        raise Conflict("Source entity is no longer valid")
    if target.valid_to is not None and _as_utc(target.valid_to) <= utcnow():
        raise Conflict("Target entity is no longer valid")

    now = utcnow()
    valid_from = payload.valid_from or now
    evidence_refs = _merge_evidence([], payload.evidence_refs)
    active = db.execute(
        select(KnowledgeRelationship).where(
            KnowledgeRelationship.org_id == org_id,
            KnowledgeRelationship.source_entity_id == source.id,
            KnowledgeRelationship.relation_type == payload.relation_type,
            KnowledgeRelationship.target_entity_id == target.id,
            KnowledgeRelationship.polarity == payload.polarity,
            KnowledgeRelationship.valid_to.is_(None),
        )
    ).scalar_one_or_none()

    if active is not None:
        before = _relationship_material(
            RelationshipCreate(
                source_entity_id=active.source_entity_id,
                target_entity_id=active.target_entity_id,
                relation_type=active.relation_type,  # type: ignore[arg-type]
                polarity=active.polarity,  # type: ignore[arg-type]
                confidence=active.confidence,
                provenance=active.provenance or {},
                properties=active.properties or {},
                evidence_refs=active.evidence_refs or [],
                note=active.note,
                valid_from=active.valid_from,
                valid_to=active.valid_to,
            ),
            active.evidence_refs or [],
            _as_utc(active.valid_from),
            active.valid_to,
        )
        after = _relationship_material(
            payload,
            evidence_refs,
            payload.valid_from or _as_utc(active.valid_from),
            payload.valid_to,
        )
        if before == after:
            active.last_seen = now
            active.confidence = max(active.confidence, payload.confidence)
            active.evidence_refs = _merge_evidence(active.evidence_refs or [], payload.evidence_refs)
            active.valid_to = payload.valid_to if payload.valid_to is not None else active.valid_to
            db.flush()
            return active, False, False
        active.valid_to = now if valid_from <= now else valid_from
        active.last_seen = now
        db.flush()
        version = active.version + 1
        supersedes_id = active.id
    else:
        version = 1
        supersedes_id = None

    relationship = KnowledgeRelationship(
        org_id=org_id,
        source_entity_id=source.id,
        target_entity_id=target.id,
        relation_type=payload.relation_type,
        polarity=payload.polarity,
        confidence=payload.confidence,
        provenance=payload.provenance,
        properties=payload.properties,
        evidence_refs=evidence_refs,
        version=version,
        supersedes_id=supersedes_id,
        first_seen=now,
        last_seen=now,
        valid_from=valid_from,
        valid_to=payload.valid_to,
        created_by=actor,
        note=payload.note,
    )
    db.add(relationship)
    db.flush()
    return relationship, True, active is not None


def update_relationship(
    db: Session,
    org_id: UUID,
    relationship_id: UUID,
    payload: RelationshipPatch,
    *,
    actor: str | None = None,
) -> KnowledgeRelationship:
    relationship = get_relationship(db, org_id, relationship_id)
    if payload.confidence is not None:
        relationship.confidence = payload.confidence
    if payload.properties is not None:
        relationship.properties = payload.properties
    if payload.evidence_refs is not None:
        relationship.evidence_refs = _merge_evidence(relationship.evidence_refs or [], payload.evidence_refs)
    if payload.note is not None:
        relationship.note = payload.note
    if payload.valid_to is not None:
        if payload.valid_to <= _as_utc(relationship.valid_from):
            raise ValidationFailure([{"field": "valid_to", "message": "valid_to must be after valid_from"}])
        relationship.valid_to = payload.valid_to
    relationship.last_seen = utcnow()
    db.flush()
    return relationship


def _active_window(as_of: datetime) -> Any:
    return and_(
        KnowledgeRelationship.valid_from <= as_of,
        or_(KnowledgeRelationship.valid_to.is_(None), KnowledgeRelationship.valid_to > as_of),
    )


def _relationship_query(
    org_id: UUID,
    *,
    as_of: datetime,
    min_confidence: float,
    relation_types: Iterable[str] | None = None,
) -> Any:
    stmt = select(KnowledgeRelationship).where(
        KnowledgeRelationship.org_id == org_id,
        _active_window(as_of),
        KnowledgeRelationship.confidence >= min_confidence,
    )
    types = list(relation_types or [])
    if types:
        stmt = stmt.where(KnowledgeRelationship.relation_type.in_(types))
    return stmt


def traverse(
    db: Session,
    org_id: UUID,
    *,
    entity_id: UUID,
    depth: int,
    direction: str,
    relation_types: list[str],
    min_confidence: float,
    as_of: datetime | None,
    max_nodes: int,
) -> TraversalResponse:
    root = get_entity(db, org_id, entity_id)
    moment = as_of or utcnow()
    nodes: dict[UUID, KnowledgeEntity] = {root.id: root}
    edges: dict[UUID, TraversalEdge] = {}
    frontier: set[UUID] = {root.id}
    truncated = False

    for level in range(1, depth + 1):
        if not frontier:
            break
        conditions = []
        if direction in {"out", "both"}:
            conditions.append(KnowledgeRelationship.source_entity_id.in_(frontier))
        if direction in {"in", "both"}:
            conditions.append(KnowledgeRelationship.target_entity_id.in_(frontier))
        if not conditions:
            break
        stmt = _relationship_query(
            org_id, as_of=moment, min_confidence=min_confidence, relation_types=relation_types
        ).where(or_(*conditions))
        relationships = list(db.execute(stmt.limit(MAX_TRAVERSAL_EDGES)).scalars())
        next_frontier: set[UUID] = set()
        for relationship in relationships:
            if relationship.id in edges:
                continue
            neighbour_id: UUID | None = None
            if relationship.source_entity_id in frontier and direction in {"out", "both"}:
                neighbour_id = relationship.target_entity_id
            elif relationship.target_entity_id in frontier and direction in {"in", "both"}:
                neighbour_id = relationship.source_entity_id
            if neighbour_id is None:
                continue
            if neighbour_id not in nodes:
                if len(nodes) >= max_nodes:
                    truncated = True
                    continue
                neighbour = db.get(KnowledgeEntity, neighbour_id)
                if neighbour is None or neighbour.org_id != org_id:
                    continue
                nodes[neighbour_id] = neighbour
            edges[relationship.id] = TraversalEdge(
                id=relationship.id,
                source_entity_id=relationship.source_entity_id,
                target_entity_id=relationship.target_entity_id,
                relation_type=relationship.relation_type,
                polarity=relationship.polarity,
                confidence=relationship.confidence,
                depth=level,
            )
            next_frontier.add(neighbour_id)
        frontier = next_frontier

    return TraversalResponse(
        root=root,  # type: ignore[arg-type]
        nodes=list(nodes.values()),  # type: ignore[arg-type]
        edges=list(edges.values()),
        truncated=truncated,
        as_of=moment,
    )


def entity_detail(db: Session, org_id: UUID, entity_id: UUID) -> EntityDetailOut:
    entity = get_entity(db, org_id, entity_id)
    aliases = list(
        db.execute(
            select(KnowledgeEntityAlias)
            .where(KnowledgeEntityAlias.org_id == org_id, KnowledgeEntityAlias.entity_id == entity.id)
            .order_by(KnowledgeEntityAlias.created_at.asc())
        ).scalars()
    )
    revisions = list(
        db.execute(
            select(KnowledgeEntityRevision)
            .where(
                KnowledgeEntityRevision.org_id == org_id,
                KnowledgeEntityRevision.entity_id == entity.id,
            )
            .order_by(KnowledgeEntityRevision.revision.desc())
        ).scalars()
    )
    relationships = list(
        db.execute(
            select(KnowledgeRelationship)
            .where(
                KnowledgeRelationship.org_id == org_id,
                or_(
                    KnowledgeRelationship.source_entity_id == entity.id,
                    KnowledgeRelationship.target_entity_id == entity.id,
                ),
            )
            .order_by(KnowledgeRelationship.first_seen.desc())
            .limit(500)
        ).scalars()
    )
    return EntityDetailOut(
        **EntityDetailOut.model_validate(entity).model_dump(exclude={"aliases", "revisions", "relationships"}),
        aliases=aliases,  # type: ignore[arg-type]
        revisions=revisions,  # type: ignore[arg-type]
        relationships=relationships,  # type: ignore[arg-type]
    )


def contradictions(db: Session, org_id: UUID) -> list[ContradictionOut]:
    asserts = aliased(KnowledgeRelationship)
    denies = aliased(KnowledgeRelationship)
    rows = db.execute(
        select(asserts, denies).where(
            asserts.org_id == org_id,
            denies.org_id == org_id,
            asserts.polarity == "asserts",
            denies.polarity == "denies",
            asserts.valid_to.is_(None),
            denies.valid_to.is_(None),
            asserts.source_entity_id == denies.source_entity_id,
            asserts.target_entity_id == denies.target_entity_id,
            asserts.relation_type == denies.relation_type,
        )
    ).all()
    results: list[ContradictionOut] = []
    for asserted, denied in rows:
        overlap_from = max(_as_utc(asserted.valid_from), _as_utc(denied.valid_from))
        ends = [value for value in (asserted.valid_to, denied.valid_to) if value is not None]
        overlap_to = min(_as_utc(value) for value in ends) if ends else None
        results.append(
            ContradictionOut(
                source_entity_id=asserted.source_entity_id,
                target_entity_id=asserted.target_entity_id,
                relation_type=asserted.relation_type,
                assert_relationship_id=asserted.id,
                deny_relationship_id=denied.id,
                assert_confidence=asserted.confidence,
                deny_confidence=denied.confidence,
                overlap_from=overlap_from,
                overlap_to=overlap_to,
            )
        )
    return results


def stats(db: Session, org_id: UUID) -> GraphStatsOut:
    entity_rows = db.execute(
        select(KnowledgeEntity.entity_type, func.count())
        .where(KnowledgeEntity.org_id == org_id)
        .group_by(KnowledgeEntity.entity_type)
    ).all()
    relation_rows = db.execute(
        select(KnowledgeRelationship.relation_type, func.count())
        .where(KnowledgeRelationship.org_id == org_id, KnowledgeRelationship.valid_to.is_(None))
        .group_by(KnowledgeRelationship.relation_type)
    ).all()
    active = db.execute(
        select(func.count())
        .select_from(KnowledgeRelationship)
        .where(KnowledgeRelationship.org_id == org_id, KnowledgeRelationship.valid_to.is_(None))
    ).scalar_one()
    total = db.execute(
        select(func.count()).select_from(KnowledgeRelationship).where(KnowledgeRelationship.org_id == org_id)
    ).scalar_one()
    without_evidence = db.execute(
        select(func.count())
        .select_from(KnowledgeRelationship)
        .where(
            KnowledgeRelationship.org_id == org_id,
            KnowledgeRelationship.valid_to.is_(None),
            func.jsonb_array_length(KnowledgeRelationship.evidence_refs) == 0,
        )
    ).scalar_one()
    low_confidence = db.execute(
        select(func.count())
        .select_from(KnowledgeRelationship)
        .where(
            KnowledgeRelationship.org_id == org_id,
            KnowledgeRelationship.valid_to.is_(None),
            KnowledgeRelationship.confidence < 0.5,
        )
    ).scalar_one()
    stale = db.execute(
        select(func.count())
        .select_from(KnowledgeEntity)
        .where(
            KnowledgeEntity.org_id == org_id,
            KnowledgeEntity.valid_to.is_not(None),
            KnowledgeEntity.valid_to <= utcnow(),
        )
    ).scalar_one()
    return GraphStatsOut(
        entities=sum(count for _, count in entity_rows),
        relationships_active=active,
        relationships_total=total,
        by_entity_type={row[0]: row[1] for row in entity_rows},
        by_relation_type={row[0]: row[1] for row in relation_rows},
        without_evidence=without_evidence,
        low_confidence=low_confidence,
        contradictions=len(contradictions(db, org_id)),
        stale_entities=stale,
    )


def _projection_entity(
    db: Session,
    org_id: UUID,
    *,
    entity_type: str,
    entity_key: str,
    label: str,
    properties: dict[str, Any],
    confidence: float,
    source: str,
    actor: str | None,
    counts: dict[str, int],
) -> KnowledgeEntity:
    payload = EntityCreate(
        entity_type=entity_type,  # type: ignore[arg-type]
        entity_key=entity_key,
        label=label,
        properties=properties,
        confidence=confidence,
        provenance={"source": source, "observed_at": utcnow().isoformat()},
    )
    entity, created, updated = upsert_entity(db, org_id, payload, actor=actor)
    if created:
        counts["entities_created"] += 1
    elif updated or entity.last_seen:
        counts["entities_updated"] += 1
    return entity


def _projection_relationship(
    db: Session,
    org_id: UUID,
    *,
    source_id: UUID,
    target_id: UUID,
    relation_type: str,
    confidence: float,
    evidence_refs: list[dict[str, Any]],
    source: str,
    actor: str | None,
    counts: dict[str, int],
) -> None:
    payload = RelationshipCreate(
        source_entity_id=source_id,
        target_entity_id=target_id,
        relation_type=relation_type,  # type: ignore[arg-type]
        confidence=confidence,
        provenance={"source": source, "observed_at": utcnow().isoformat()},
        evidence_refs=evidence_refs,
    )
    _relationship, created, versioned = upsert_relationship(db, org_id, payload, actor=actor)
    if created and not versioned:
        counts["relationships_created"] += 1
    elif versioned:
        counts["relationships_updated"] += 1


def project_inventory(
    db: Session,
    org_id: UUID,
    payload: ProjectionRequest,
    *,
    actor: str | None = None,
) -> ProjectionResult:
    counts: dict[str, int] = {
        "entities_created": 0,
        "entities_updated": 0,
        "relationships_created": 0,
        "relationships_updated": 0,
        "skipped": 0,
    }
    per_source = {"assets": 0, "vulnerabilities": 0, "incidents": 0, "indicators": 0}
    sources = set(payload.sources)
    limit = payload.limit

    asset_entities: dict[UUID, KnowledgeEntity] = {}
    if "assets" in sources:
        assets = list(
            db.execute(
                select(Asset).where(Asset.org_id == org_id, Asset.deleted_at.is_(None)).order_by(Asset.id).limit(limit)
            ).scalars()
        )
        for asset in assets:
            properties = {
                "kind": asset.kind,
                "subtype": asset.subtype,
                "criticality": asset.criticality,
                "criticality_label": _criticality_label(asset.criticality),
                "environment": asset.environment,
                "owner": asset.owner,
                "ip_addresses": asset.ip_addresses or [],
                "hostnames": asset.hostnames or [],
                "tags": asset.tags or [],
                "status": asset.status,
            }
            entity = _projection_entity(
                db,
                org_id,
                entity_type="asset",
                entity_key=f"asset:{asset.id}",
                label=asset.name,
                properties=properties,
                confidence=0.9,
                source="asset_inventory",
                actor=actor,
                counts=counts,
            )
            asset_entities[asset.id] = entity
            per_source["assets"] += 1

    def entity_for_asset(asset_id: UUID) -> KnowledgeEntity | None:
        if asset_id in asset_entities:
            return asset_entities[asset_id]
        asset = db.get(Asset, asset_id)
        if asset is None or asset.org_id != org_id or asset.deleted_at is not None:
            return None
        entity = _projection_entity(
            db,
            org_id,
            entity_type="asset",
            entity_key=f"asset:{asset.id}",
            label=asset.name,
            properties={
                "kind": asset.kind,
                "subtype": asset.subtype,
                "criticality": asset.criticality,
                "criticality_label": _criticality_label(asset.criticality),
                "environment": asset.environment,
                "owner": asset.owner,
                "ip_addresses": asset.ip_addresses or [],
                "hostnames": asset.hostnames or [],
                "tags": asset.tags or [],
                "status": asset.status,
            },
            confidence=0.9,
            source="asset_inventory",
            actor=actor,
            counts=counts,
        )
        asset_entities[asset.id] = entity
        return entity

    if "vulnerabilities" in sources:
        vulnerabilities = list(
            db.execute(
                select(Vulnerability).where(Vulnerability.org_id == org_id).order_by(Vulnerability.id).limit(limit)
            ).scalars()
        )
        for vulnerability in vulnerabilities:
            key = f"cve:{vulnerability.cve_id}" if vulnerability.cve_id else f"vuln:{vulnerability.id}"
            entity = _projection_entity(
                db,
                org_id,
                entity_type="vulnerability",
                entity_key=key,
                label=vulnerability.cve_id or vulnerability.title,
                properties={
                    "title": vulnerability.title,
                    "severity": vulnerability.severity,
                    "cvss": vulnerability.cvss_score,
                    "epss": vulnerability.epss_score,
                    "kev": vulnerability.kev,
                    "status": vulnerability.status,
                    "exploitable": vulnerability.exploitable,
                    "priority_score": vulnerability.priority_score,
                },
                confidence=0.85,
                source="vulnerability_inventory",
                actor=actor,
                counts=counts,
            )
            if vulnerability.asset_id:
                target = entity_for_asset(vulnerability.asset_id)
                if target is not None:
                    _projection_relationship(
                        db,
                        org_id,
                        source_id=entity.id,
                        target_id=target.id,
                        relation_type="AFFECTS",
                        confidence=0.9,
                        evidence_refs=[
                            {
                                "type": "vulnerability",
                                "id": str(vulnerability.id),
                                "cve": vulnerability.cve_id,
                                "sha256": None,
                            }
                        ],
                        source="vulnerability_inventory",
                        actor=actor,
                        counts=counts,
                    )
            per_source["vulnerabilities"] += 1

    if "incidents" in sources:
        incidents = list(
            db.execute(select(Incident).where(Incident.org_id == org_id).order_by(Incident.id).limit(limit)).scalars()
        )
        for incident in incidents:
            entity = _projection_entity(
                db,
                org_id,
                entity_type="incident",
                entity_key=f"incident:{incident.id}",
                label=f"{incident.ref} — {incident.title}",
                properties={
                    "severity": incident.severity,
                    "status": incident.status,
                    "priority": incident.priority,
                    "detected_at": incident.detected_at.isoformat(),
                    "mitre": incident.mitre or [],
                },
                confidence=0.95,
                source="incident_management",
                actor=actor,
                counts=counts,
            )
            for raw_asset_id in incident.affected_asset_ids or []:
                try:
                    asset_id = UUID(str(raw_asset_id))
                except (ValueError, TypeError):
                    counts["skipped"] += 1
                    continue
                target = entity_for_asset(asset_id)
                if target is None:
                    counts["skipped"] += 1
                    continue
                _projection_relationship(
                    db,
                    org_id,
                    source_id=entity.id,
                    target_id=target.id,
                    relation_type="AFFECTS",
                    confidence=0.95,
                    evidence_refs=[{"type": "incident", "id": str(incident.id), "ref": incident.ref}],
                    source="incident_management",
                    actor=actor,
                    counts=counts,
                )
            per_source["incidents"] += 1

    if "indicators" in sources:
        indicators = list(
            db.execute(
                select(ThreatIndicator)
                .where(ThreatIndicator.org_id == org_id)
                .order_by(ThreatIndicator.id)
                .limit(limit)
            ).scalars()
        )
        for indicator in indicators:
            _projection_entity(
                db,
                org_id,
                entity_type="indicator",
                entity_key=f"indicator:{indicator.indicator_type}:{indicator.value}",
                label=f"{indicator.indicator_type}: {indicator.value}",
                properties={
                    "indicator_type": indicator.indicator_type,
                    "severity": indicator.severity,
                    "confidence": indicator.confidence,
                    "source": indicator.source,
                    "active": indicator.active,
                    "expires_at": indicator.expires_at.isoformat() if indicator.expires_at else None,
                },
                confidence=min(1.0, max(0.0, indicator.confidence / 100.0)),
                source="threat_intelligence",
                actor=actor,
                counts=counts,
            )
            per_source["indicators"] += 1

    return ProjectionResult(**counts, per_source=per_source)


def merge_entities(
    db: Session,
    org_id: UUID,
    payload: MergeRequest,
    *,
    actor: str | None = None,
) -> KnowledgeEntity:
    if payload.source_entity_id == payload.target_entity_id:
        raise ValidationFailure([{"field": "target_entity_id", "message": "Cannot merge an entity into itself"}])
    source = get_entity(db, org_id, payload.source_entity_id)
    target = get_entity(db, org_id, payload.target_entity_id)
    if source.entity_type != target.entity_type:
        raise Conflict("Entities of different types cannot be merged without an explicit mapping")

    existing_alias = db.execute(
        select(KnowledgeEntityAlias).where(
            KnowledgeEntityAlias.org_id == org_id,
            KnowledgeEntityAlias.alias_type == payload.alias_type,
            KnowledgeEntityAlias.alias_value == payload.alias_value,
        )
    ).scalar_one_or_none()
    if existing_alias is not None and existing_alias.entity_id != target.id:
        raise Conflict("Alias already points to a different entity")

    now = utcnow()
    db.add(
        KnowledgeEntityRevision(
            org_id=org_id,
            entity_id=source.id,
            revision=source.revision,
            label=source.label,
            properties=source.properties or {},
            confidence=source.confidence,
            provenance=source.provenance or {},
            superseded_at=now,
            created_by=actor,
        )
    )
    source.revision += 1
    source.properties = {
        **(source.properties or {}),
        "merged_into": str(target.id),
        "merge_reason": payload.reason,
    }
    source.valid_to = now
    source.last_seen = now
    if existing_alias is None:
        db.add(
            KnowledgeEntityAlias(
                org_id=org_id,
                entity_id=target.id,
                alias_type=payload.alias_type,
                alias_value=payload.alias_value,
                evidence=payload.evidence,
                created_by=actor,
            )
        )

    relationships = list(
        db.execute(
            select(KnowledgeRelationship).where(
                KnowledgeRelationship.org_id == org_id,
                KnowledgeRelationship.valid_to.is_(None),
                or_(
                    KnowledgeRelationship.source_entity_id == source.id,
                    KnowledgeRelationship.target_entity_id == source.id,
                ),
            )
        ).scalars()
    )
    for relationship in relationships:
        new_source = target.id if relationship.source_entity_id == source.id else relationship.source_entity_id
        new_target = target.id if relationship.target_entity_id == source.id else relationship.target_entity_id
        if new_source == new_target:
            relationship.valid_to = now
            continue
        duplicate = db.execute(
            select(KnowledgeRelationship).where(
                KnowledgeRelationship.org_id == org_id,
                KnowledgeRelationship.id != relationship.id,
                KnowledgeRelationship.source_entity_id == new_source,
                KnowledgeRelationship.target_entity_id == new_target,
                KnowledgeRelationship.relation_type == relationship.relation_type,
                KnowledgeRelationship.polarity == relationship.polarity,
                KnowledgeRelationship.valid_to.is_(None),
            )
        ).scalar_one_or_none()
        if duplicate is not None:
            duplicate.evidence_refs = _merge_evidence(duplicate.evidence_refs or [], relationship.evidence_refs or [])
            duplicate.last_seen = now
            relationship.valid_to = now
        else:
            relationship.source_entity_id = new_source
            relationship.target_entity_id = new_target
            relationship.last_seen = now
    db.flush()
    return target


def attack_paths(
    db: Session,
    org_id: UUID,
    *,
    start_entity_id: UUID,
    max_depth: int = 4,
    max_nodes: int = 300,
) -> list[AttackPathOut]:
    start = get_entity(db, org_id, start_entity_id)
    if start.entity_type != "asset":
        raise ValidationFailure([{"field": "start_entity_id", "message": "Attack paths must start at an asset"}])

    moment = utcnow()
    visited: dict[UUID, int] = {start.id: 0}
    results: list[AttackPathOut] = []
    stack: list[tuple[UUID, list[UUID], list[str], float]] = [(start.id, [start.id], [], 1.0)]
    while stack and len(results) < MAX_ATTACK_PATHS and len(visited) < max_nodes:
        current, path, relations, confidence = stack.pop()
        depth = len(relations)
        if depth >= max_depth:
            continue
        edges = list(
            db.execute(
                _relationship_query(
                    org_id,
                    as_of=moment,
                    min_confidence=0.0,
                    relation_types=ATTACK_RELATIONS,
                ).where(
                    or_(
                        KnowledgeRelationship.source_entity_id == current,
                        KnowledgeRelationship.target_entity_id == current,
                    )
                )
            ).scalars()
        )
        for relationship in edges:
            neighbour_id = (
                relationship.target_entity_id
                if relationship.source_entity_id == current
                else relationship.source_entity_id
            )
            if neighbour_id in path:
                continue
            neighbour = db.get(KnowledgeEntity, neighbour_id)
            if neighbour is None or neighbour.org_id != org_id:
                continue
            visited.setdefault(neighbour_id, depth + 1)
            next_path = [*path, neighbour_id]
            next_relations = [*relations, relationship.relation_type]
            next_confidence = min(confidence, relationship.confidence)
            criticality = str((neighbour.properties or {}).get("criticality_label", "")).lower()
            if neighbour.entity_type == "asset" and criticality in CRITICAL_LEVELS:
                results.append(
                    AttackPathOut(
                        start_entity_id=start.id,
                        target_entity_id=neighbour.id,
                        target_label=neighbour.label,
                        depth=len(next_relations),
                        node_ids=next_path,
                        relation_types=next_relations,
                        min_confidence=next_confidence,
                    )
                )
                if len(results) >= MAX_ATTACK_PATHS:
                    break
            if len(next_relations) < max_depth:
                stack.append((neighbour.id, next_path, next_relations, next_confidence))
    results.sort(key=lambda item: (-item.min_confidence, item.depth))
    return results
