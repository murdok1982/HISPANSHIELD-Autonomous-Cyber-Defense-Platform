"""Temporal cyber knowledge graph API."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response
from sqlalchemy import func, or_, select

from app.core.db import utcnow
from app.core.deps import RequestContext, require_permission
from app.core.idempotency import execute as execute_idempotent
from app.core.schemas import Page, paginate
from app.models.knowledge import KnowledgeEntity, KnowledgeRelationship
from app.modules.graph import service
from app.modules.graph.schemas import (
    AttackPathOut,
    ContradictionOut,
    EntityCreate,
    EntityDetailOut,
    EntityOut,
    EntityPatch,
    GraphStatsOut,
    MergeRequest,
    ProjectionRequest,
    ProjectionResult,
    RelationshipCreate,
    RelationshipOut,
    RelationshipPatch,
    TraversalRequest,
    TraversalResponse,
)

router = APIRouter(prefix="/graph", tags=["Knowledge Graph"])


@router.get("/stats", response_model=GraphStatsOut, summary="Graph coverage, confidence and conflict counters")
def graph_stats(ctx: RequestContext = Depends(require_permission("graph:read"))) -> GraphStatsOut:
    return service.stats(ctx.db, ctx.org.id)


@router.get("/entities", response_model=Page[EntityOut], summary="Search graph entities")
def list_entities(
    ctx: RequestContext = Depends(require_permission("graph:read")),
    entity_type: str | None = Query(default=None, max_length=40),
    q: str | None = Query(default=None, max_length=200),
    active_only: bool = Query(default=True),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> Page[EntityOut]:
    stmt = select(KnowledgeEntity).where(KnowledgeEntity.org_id == ctx.org.id)
    if entity_type:
        stmt = stmt.where(KnowledgeEntity.entity_type == entity_type)
    if q:
        needle = f"%{q.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(KnowledgeEntity.label).like(needle),
                func.lower(KnowledgeEntity.entity_key).like(needle),
            )
        )
    if active_only:
        stmt = stmt.where(or_(KnowledgeEntity.valid_to.is_(None), KnowledgeEntity.valid_to > utcnow()))
    stmt = stmt.order_by(KnowledgeEntity.last_seen.desc(), KnowledgeEntity.id.asc())
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(ctx.db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars())
    return Page[EntityOut](**paginate([EntityOut.model_validate(row) for row in rows], int(total), page, page_size))


@router.post("/entities", response_model=EntityOut, status_code=201, summary="Create or refresh an entity")
def create_entity(
    payload: EntityCreate,
    response: Response,
    ctx: RequestContext = Depends(require_permission("graph:write")),
) -> EntityOut:
    entity, created, updated = service.upsert_entity(ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id)
    if not created:
        response.status_code = 200
    ctx.audit(
        action="graph.entity.upsert",
        resource_type="knowledge_entity",
        resource_id=str(entity.id),
        payload={"created": created, "updated": updated, "entity_type": entity.entity_type},
    )
    ctx.db.commit()
    return EntityOut.model_validate(entity)


@router.post("/entities/merge", response_model=EntityOut, summary="Merge a duplicate entity with evidence")
def merge_entities(
    payload: MergeRequest,
    ctx: RequestContext = Depends(require_permission("graph:write")),
) -> EntityOut:
    target = service.merge_entities(ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="graph.entity.merge",
        resource_type="knowledge_entity",
        resource_id=str(target.id),
        payload={
            "source_entity_id": str(payload.source_entity_id),
            "target_entity_id": str(payload.target_entity_id),
            "alias_type": payload.alias_type,
            "reason": payload.reason,
        },
    )
    ctx.db.commit()
    return EntityOut.model_validate(target)


@router.get("/entities/{entity_id}", response_model=EntityDetailOut, summary="Entity detail with history")
def entity_detail(entity_id: UUID, ctx: RequestContext = Depends(require_permission("graph:read"))) -> EntityDetailOut:
    return service.entity_detail(ctx.db, ctx.org.id, entity_id)


@router.patch("/entities/{entity_id}", response_model=EntityOut, summary="Correct entity attributes")
def patch_entity(
    entity_id: UUID,
    payload: EntityPatch,
    ctx: RequestContext = Depends(require_permission("graph:write")),
) -> EntityOut:
    entity = service.update_entity(ctx.db, ctx.org.id, entity_id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="graph.entity.update",
        resource_type="knowledge_entity",
        resource_id=str(entity.id),
        payload={"revision": entity.revision},
    )
    ctx.db.commit()
    return EntityOut.model_validate(entity)


@router.get("/relationships", response_model=Page[RelationshipOut], summary="Search relationships")
def list_relationships(
    ctx: RequestContext = Depends(require_permission("graph:read")),
    source_entity_id: UUID | None = Query(default=None),
    target_entity_id: UUID | None = Query(default=None),
    relation_type: str | None = Query(default=None, max_length=40),
    active_only: bool = Query(default=True),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> Page[RelationshipOut]:
    stmt = select(KnowledgeRelationship).where(KnowledgeRelationship.org_id == ctx.org.id)
    if source_entity_id:
        stmt = stmt.where(KnowledgeRelationship.source_entity_id == source_entity_id)
    if target_entity_id:
        stmt = stmt.where(KnowledgeRelationship.target_entity_id == target_entity_id)
    if relation_type:
        stmt = stmt.where(KnowledgeRelationship.relation_type == relation_type)
    if active_only:
        now = utcnow()
        stmt = stmt.where(
            KnowledgeRelationship.valid_from <= now,
            or_(KnowledgeRelationship.valid_to.is_(None), KnowledgeRelationship.valid_to > now),
        )
    stmt = stmt.order_by(KnowledgeRelationship.first_seen.desc(), KnowledgeRelationship.id.asc())
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(ctx.db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars())
    return Page[RelationshipOut](
        **paginate([RelationshipOut.model_validate(row) for row in rows], int(total), page, page_size)
    )


@router.post(
    "/relationships",
    response_model=RelationshipOut,
    status_code=201,
    summary="Assert a relationship with provenance and evidence",
)
def create_relationship(
    payload: RelationshipCreate,
    response: Response,
    ctx: RequestContext = Depends(require_permission("graph:write")),
) -> RelationshipOut:
    relationship, created, versioned = service.upsert_relationship(
        ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id
    )
    if not created:
        response.status_code = 200
    ctx.audit(
        action="graph.relationship.upsert",
        resource_type="knowledge_relationship",
        resource_id=str(relationship.id),
        payload={
            "created": created,
            "versioned": versioned,
            "relation_type": relationship.relation_type,
            "polarity": relationship.polarity,
            "version": relationship.version,
        },
    )
    ctx.db.commit()
    return RelationshipOut.model_validate(relationship)


@router.patch(
    "/relationships/{relationship_id}",
    response_model=RelationshipOut,
    summary="Correct or expire a relationship",
)
def patch_relationship(
    relationship_id: UUID,
    payload: RelationshipPatch,
    ctx: RequestContext = Depends(require_permission("graph:write")),
) -> RelationshipOut:
    relationship = service.update_relationship(
        ctx.db, ctx.org.id, relationship_id, payload, actor=ctx.actor_email or ctx.actor_id
    )
    ctx.audit(
        action="graph.relationship.update",
        resource_type="knowledge_relationship",
        resource_id=str(relationship.id),
        payload={"valid_to": relationship.valid_to.isoformat() if relationship.valid_to else None},
    )
    ctx.db.commit()
    return RelationshipOut.model_validate(relationship)


@router.post("/traverse", response_model=TraversalResponse, summary="Bounded graph traversal as of a timestamp")
def traverse(
    payload: TraversalRequest,
    ctx: RequestContext = Depends(require_permission("graph:read")),
) -> TraversalResponse:
    return service.traverse(
        ctx.db,
        ctx.org.id,
        entity_id=payload.entity_id,
        depth=payload.depth,
        direction=payload.direction,
        relation_types=list(payload.relation_types),
        min_confidence=payload.min_confidence,
        as_of=payload.as_of,
        max_nodes=payload.max_nodes,
    )


@router.get("/contradictions", response_model=list[ContradictionOut], summary="Asserted and denied claims that overlap")
def list_contradictions(ctx: RequestContext = Depends(require_permission("graph:read"))) -> list[ContradictionOut]:
    return service.contradictions(ctx.db, ctx.org.id)


@router.post(
    "/project",
    response_model=ProjectionResult,
    summary="Project the existing inventory into the graph (idempotent)",
)
def project_inventory(
    payload: ProjectionRequest,
    response: Response,
    ctx: RequestContext = Depends(require_permission("graph:write")),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> ProjectionResult:
    def run() -> ProjectionResult:
        result = service.project_inventory(ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id)
        ctx.audit(
            action="graph.project",
            resource_type="knowledge_graph",
            payload={
                "sources": payload.sources,
                "entities_created": result.entities_created,
                "relationships_created": result.relationships_created,
                "skipped": result.skipped,
            },
        )
        ctx.db.commit()
        return result

    body, replayed = execute_idempotent(
        ctx,
        idempotency_key,
        method="POST",
        path="/api/v1/graph/project",
        payload=payload,
        fn=run,
    )
    if replayed:
        response.headers["Idempotent-Replayed"] = "true"
    return body  # type: ignore[return-value]


@router.get(
    "/attack-paths",
    response_model=list[AttackPathOut],
    summary="Bounded paths from an exposed asset to critical assets",
)
def attack_paths(
    ctx: RequestContext = Depends(require_permission("graph:read")),
    start_entity_id: UUID = Query(...),
    max_depth: int = Query(default=4, ge=1, le=4),
    max_nodes: int = Query(default=300, ge=10, le=1000),
) -> list[AttackPathOut]:
    return service.attack_paths(
        ctx.db, ctx.org.id, start_entity_id=start_entity_id, max_depth=max_depth, max_nodes=max_nodes
    )
