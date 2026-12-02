"""Detection laboratory API: datasets, backtests, version approval and promotion."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select

from app.core.deps import RequestContext, require_permission
from app.core.schemas import Page, paginate
from app.models.detection_lab import DetectionBacktest, DetectionDataset, DetectionRuleVersion
from app.modules.detection_lab import service
from app.modules.detection_lab.schemas import (
    ApproveRequest,
    BacktestOut,
    BacktestRequest,
    DatasetCreate,
    DatasetDetailOut,
    DatasetSummaryOut,
    LabSummaryOut,
    PromoteRequest,
    RejectRequest,
    VersionCreate,
    VersionOut,
)

router = APIRouter(prefix="/siem", tags=["Detection Laboratory"])


@router.get("/lab/summary", response_model=LabSummaryOut, summary="Detection laboratory quality summary")
def lab_summary(ctx: RequestContext = Depends(require_permission("detection:read"))) -> LabSummaryOut:
    return service.lab_summary(ctx.db, ctx.org.id)


@router.get(
    "/lab/datasets",
    response_model=Page[DatasetSummaryOut],
    summary="List labelled detection datasets",
)
def list_datasets(
    ctx: RequestContext = Depends(require_permission("detection:read")),
    kind: str | None = Query(default=None, max_length=20),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> Page[DatasetSummaryOut]:
    stmt = select(DetectionDataset).where(DetectionDataset.org_id == ctx.org.id)
    if kind:
        stmt = stmt.where(DetectionDataset.kind == kind)
    stmt = stmt.order_by(DetectionDataset.created_at.desc(), DetectionDataset.id.asc())
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(ctx.db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars())
    return Page[DatasetSummaryOut](
        **paginate([service.dataset_summary(row) for row in rows], int(total), page, page_size)
    )


@router.post(
    "/lab/datasets",
    response_model=DatasetDetailOut,
    status_code=201,
    summary="Create a labelled dataset from events already in this organization",
)
def create_dataset(
    payload: DatasetCreate, ctx: RequestContext = Depends(require_permission("detection:write"))
) -> DatasetDetailOut:
    dataset = service.create_dataset(ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="detection.dataset.create",
        resource_type="detection_dataset",
        resource_id=str(dataset.id),
        payload={"events": len(dataset.event_ids or []), "kind": dataset.kind},
    )
    ctx.db.commit()
    return service.dataset_detail(dataset)


@router.get(
    "/lab/datasets/{dataset_id}",
    response_model=DatasetDetailOut,
    summary="Dataset events and labels",
)
def dataset_detail(
    dataset_id: UUID, ctx: RequestContext = Depends(require_permission("detection:read"))
) -> DatasetDetailOut:
    dataset = service.get_dataset(ctx.db, ctx.org.id, dataset_id)
    return service.dataset_detail(dataset)


@router.post(
    "/lab/backtests",
    response_model=BacktestOut,
    status_code=201,
    summary="Evaluate a rule definition against a labelled dataset",
)
def run_backtest(
    payload: BacktestRequest, ctx: RequestContext = Depends(require_permission("detection:write"))
) -> BacktestOut:
    backtest = service.run_backtest(ctx.db, ctx.org.id, payload, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="detection.backtest.run",
        resource_type="detection_backtest",
        resource_id=str(backtest.id),
        payload={
            "rule_id": str(backtest.rule_id),
            "samples": backtest.samples,
            "precision": backtest.metrics.get("precision"),
            "recall": backtest.metrics.get("recall"),
        },
    )
    ctx.db.commit()
    return BacktestOut.model_validate(backtest)


@router.get(
    "/lab/backtests",
    response_model=Page[BacktestOut],
    summary="List backtest results",
)
def list_backtests(
    ctx: RequestContext = Depends(require_permission("detection:read")),
    rule_id: UUID | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> Page[BacktestOut]:
    stmt = select(DetectionBacktest).where(DetectionBacktest.org_id == ctx.org.id)
    if rule_id:
        stmt = stmt.where(DetectionBacktest.rule_id == rule_id)
    stmt = stmt.order_by(DetectionBacktest.created_at.desc(), DetectionBacktest.id.asc())
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(ctx.db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars())
    return Page[BacktestOut](**paginate([BacktestOut.model_validate(row) for row in rows], int(total), page, page_size))


@router.get(
    "/lab/backtests/{backtest_id}",
    response_model=BacktestOut,
    summary="Backtest detail",
)
def backtest_detail(
    backtest_id: UUID, ctx: RequestContext = Depends(require_permission("detection:read"))
) -> BacktestOut:
    backtest = service.get_backtest(ctx.db, ctx.org.id, backtest_id)
    return BacktestOut.model_validate(backtest)


@router.get(
    "/rules/{rule_id}/versions",
    response_model=list[VersionOut],
    summary="Rule version history",
)
def list_versions(
    rule_id: UUID, ctx: RequestContext = Depends(require_permission("detection:read"))
) -> list[VersionOut]:
    service.get_rule(ctx.db, ctx.org.id, rule_id)
    rows = list(
        ctx.db.execute(
            select(DetectionRuleVersion)
            .where(
                DetectionRuleVersion.org_id == ctx.org.id,
                DetectionRuleVersion.rule_id == rule_id,
            )
            .order_by(DetectionRuleVersion.version.desc())
        ).scalars()
    )
    return [service.version_view(row) for row in rows]


@router.post(
    "/rules/{rule_id}/versions",
    response_model=VersionOut,
    status_code=201,
    summary="Snapshot the current rule definition as a candidate version",
)
def create_version(
    rule_id: UUID,
    payload: VersionCreate,
    ctx: RequestContext = Depends(require_permission("detection:write")),
) -> VersionOut:
    version = service.create_version(ctx.db, ctx.org.id, rule_id, payload.notes, actor=ctx.actor_email or ctx.actor_id)
    ctx.audit(
        action="detection.version.create",
        resource_type="detection_rule_version",
        resource_id=str(version.id),
        payload={"rule_id": str(version.rule_id), "version": version.version},
    )
    ctx.db.commit()
    return service.version_view(version)


@router.post(
    "/lab/versions/{version_id}/approve",
    response_model=VersionOut,
    summary="Approve a version bound to a passing backtest (independent reviewer)",
)
def approve_version(
    version_id: UUID,
    payload: ApproveRequest,
    ctx: RequestContext = Depends(require_permission("detection:approve")),
) -> VersionOut:
    version = service.approve_version(
        ctx.db,
        ctx.org.id,
        version_id,
        payload,
        reviewer=ctx.actor_email or ctx.actor_id,
    )
    ctx.audit(
        action="detection.version.approve",
        resource_type="detection_rule_version",
        resource_id=str(version.id),
        payload={
            "rule_id": str(version.rule_id),
            "version": version.version,
            "backtest_id": str(version.backtest_id),
        },
    )
    ctx.db.commit()
    return service.version_view(version)


@router.post(
    "/lab/versions/{version_id}/reject",
    response_model=VersionOut,
    summary="Reject a candidate version",
)
def reject_version(
    version_id: UUID,
    payload: RejectRequest,
    ctx: RequestContext = Depends(require_permission("detection:approve")),
) -> VersionOut:
    version = service.reject_version(
        ctx.db, ctx.org.id, version_id, payload.note, reviewer=ctx.actor_email or ctx.actor_id
    )
    ctx.audit(
        action="detection.version.reject",
        resource_type="detection_rule_version",
        resource_id=str(version.id),
        payload={"rule_id": str(version.rule_id), "version": version.version},
    )
    ctx.db.commit()
    return service.version_view(version)


@router.post(
    "/rules/{rule_id}/promote",
    summary="Promote an approved version to production (explicit deployment)",
)
def promote_version(
    rule_id: UUID,
    payload: PromoteRequest,
    ctx: RequestContext = Depends(require_permission("detection:deploy")),
) -> dict[str, object]:
    rule = service.promote_version(
        ctx.db, ctx.org.id, rule_id, payload.version_id, actor=ctx.actor_email or ctx.actor_id
    )
    ctx.audit(
        action="detection.rule.promote",
        resource_type="detection_rule",
        resource_id=str(rule.id),
        payload={"version": rule.version, "version_id": str(payload.version_id)},
    )
    ctx.db.commit()
    return {
        "rule_id": str(rule.id),
        "version": rule.version,
        "status": rule.status,
        "definition": rule.definition,
    }
