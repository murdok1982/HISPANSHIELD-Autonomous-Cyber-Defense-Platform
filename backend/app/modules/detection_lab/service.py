"""Detection laboratory: deterministic backtesting, version approval and promotion.

A candidate rule never reaches production because a test passed. Approval is a
separate, independent decision bound to a specific backtest of the exact same
definition hash; promotion is an explicit human action that mutates the rule.
"""

from __future__ import annotations

import hashlib
import json
import time
from datetime import timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.core.errors import Conflict, Forbidden, NotFound, ValidationFailure
from app.models.detection_lab import DetectionBacktest, DetectionDataset, DetectionRuleVersion
from app.models.events import DetectionRule, SecurityEvent
from app.modules.detection_lab.schemas import (
    ApproveRequest,
    BacktestRequest,
    DatasetCreate,
    DatasetDetailOut,
    DatasetSummaryOut,
    LabSummaryOut,
    VersionOut,
)
from app.services.detection import DefinitionError, evaluate_rule, group_values, validate_definition

LABELLED_VALUES = {"malicious", "benign", "unknown"}


def _as_utc(value: Any) -> Any:
    return value


def _definition_hash(definition: dict[str, Any]) -> str:
    canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def get_rule(db: Session, org_id: UUID, rule_id: UUID, *, writable: bool = False) -> DetectionRule:
    rule = db.get(DetectionRule, rule_id)
    if rule is None or (rule.org_id is not None and rule.org_id != org_id):
        raise NotFound("Detection rule")
    if writable and rule.org_id != org_id:
        raise Forbidden("Built-in rules cannot be modified or versioned per organization")
    return rule


def get_dataset(db: Session, org_id: UUID, dataset_id: UUID) -> DetectionDataset:
    dataset = db.get(DetectionDataset, dataset_id)
    if dataset is None or dataset.org_id != org_id:
        raise NotFound("Detection dataset")
    return dataset


def get_version(db: Session, org_id: UUID, version_id: UUID) -> DetectionRuleVersion:
    version = db.get(DetectionRuleVersion, version_id)
    if version is None or version.org_id != org_id:
        raise NotFound("Detection rule version")
    return version


def get_backtest(db: Session, org_id: UUID, backtest_id: UUID) -> DetectionBacktest:
    backtest = db.get(DetectionBacktest, backtest_id)
    if backtest is None or backtest.org_id != org_id:
        raise NotFound("Detection backtest")
    return backtest


def dataset_summary(dataset: DetectionDataset) -> DatasetSummaryOut:
    labels = dataset.labels or {}
    counts: dict[str, int] = {}
    for value in labels.values():
        counts[value] = counts.get(value, 0) + 1
    return DatasetSummaryOut(
        id=dataset.id,
        name=dataset.name,
        description=dataset.description,
        kind=dataset.kind,
        event_count=len(dataset.event_ids or []),
        label_counts=counts,
        metadata=dataset.metadata_json or {},
        created_by=dataset.created_by,
        created_at=dataset.created_at,
    )


def dataset_detail(dataset: DetectionDataset) -> DatasetDetailOut:
    summary = dataset_summary(dataset)
    return DatasetDetailOut(
        **summary.model_dump(),
        event_ids=list(dataset.event_ids or []),
        labels=dict(dataset.labels or {}),
    )


def create_dataset(db: Session, org_id: UUID, payload: DatasetCreate, *, actor: str | None) -> DetectionDataset:
    existing = db.execute(
        select(DetectionDataset).where(DetectionDataset.org_id == org_id, DetectionDataset.name == payload.name)
    ).scalar_one_or_none()
    if existing is not None:
        raise Conflict("A dataset with that name already exists")
    found = set(
        db.execute(
            select(SecurityEvent.id).where(SecurityEvent.org_id == org_id, SecurityEvent.id.in_(payload.event_ids))
        ).scalars()
    )
    missing = [item for item in payload.event_ids if item not in found]
    if missing:
        raise ValidationFailure(
            [{"field": "event_ids", "message": f"Events not found in this organization: {missing[:5]}"}]
        )
    dataset = DetectionDataset(
        org_id=org_id,
        name=payload.name,
        description=payload.description,
        kind=payload.kind,
        event_ids=list(payload.event_ids),
        labels=dict(payload.labels),
        metadata_json=payload.metadata,
        created_by=actor,
    )
    db.add(dataset)
    db.flush()
    return dataset


def _predict(definition: dict[str, Any], events: list[SecurityEvent], *, apply_threshold: bool) -> set[int]:
    threshold = definition.get("threshold") if apply_threshold else None
    matches = {event.id: evaluate_rule(definition, event).matched for event in events}
    if not isinstance(threshold, dict):
        return {event_id for event_id, matched in matches.items() if matched}
    required = int(threshold.get("count", 1))
    window_seconds = int(threshold.get("window_seconds", 300))
    group_by = threshold.get("group_by")
    if not isinstance(group_by, list):
        group_by = [group_by] if group_by else []
    groups: dict[str, list[SecurityEvent]] = {}
    for event in events:
        if not matches.get(event.id):
            continue
        key = json.dumps(group_values(event, group_by), sort_keys=True, separators=(",", ":"))
        groups.setdefault(key, []).append(event)
    predicted: set[int] = set()
    for rows in groups.values():
        rows.sort(key=lambda item: item.occurred_at)
        for index, event in enumerate(rows):
            window_start = event.occurred_at - timedelta(seconds=window_seconds)
            window_events = [other for other in rows[: index + 1] if other.occurred_at >= window_start]
            if len(window_events) >= required:
                predicted.update(item.id for item in window_events)
    return predicted


def run_backtest(db: Session, org_id: UUID, payload: BacktestRequest, *, actor: str | None) -> DetectionBacktest:
    rule = get_rule(db, org_id, payload.rule_id)
    dataset = get_dataset(db, org_id, payload.dataset_id)
    definition = payload.definition if payload.definition is not None else rule.definition
    try:
        validate_definition(definition)
    except DefinitionError as exc:
        raise ValidationFailure(exc.details) from exc
    if payload.rule_version_id is not None:
        version = get_version(db, org_id, payload.rule_version_id)
        if version.rule_id != rule.id:
            raise ValidationFailure([{"field": "rule_version_id", "message": "Version belongs to another rule"}])

    events = list(
        db.execute(
            select(SecurityEvent).where(SecurityEvent.org_id == org_id, SecurityEvent.id.in_(dataset.event_ids or []))
        ).scalars()
    )
    if not events:
        raise ValidationFailure([{"field": "dataset_id", "message": "Dataset has no accessible events"}])

    started = time.perf_counter()
    predicted = _predict(definition, events, apply_threshold=payload.apply_threshold)
    duration_ms = round((time.perf_counter() - started) * 1000, 3)

    labels = dataset.labels or {}
    tp = fp = fn = tn = unknown = 0
    for event in events:
        label = labels.get(str(event.id), "unknown")
        positive = event.id in predicted
        if label == "malicious":
            if positive:
                tp += 1
            else:
                fn += 1
        elif label == "benign":
            if positive:
                fp += 1
            else:
                tn += 1
        else:
            unknown += 1
    labelled = tp + fp + fn + tn
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    false_positive_rate = fp / (fp + tn) if (fp + tn) else 0.0
    false_negative_rate = fn / (fn + tp) if (fn + tp) else 0.0
    accuracy = (tp + tn) / labelled if labelled else 0.0
    metrics = {
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "false_positive_rate": round(false_positive_rate, 6),
        "false_negative_rate": round(false_negative_rate, 6),
        "accuracy": round(accuracy, 6),
        "evaluation_latency_ms": duration_ms,
    }
    backtest = DetectionBacktest(
        org_id=org_id,
        rule_id=rule.id,
        rule_version_id=payload.rule_version_id,
        dataset_id=dataset.id,
        definition_hash=_definition_hash(definition),
        status="passed" if labelled else "invalid",
        samples=len(events),
        labelled_samples=labelled,
        confusion={"tp": tp, "fp": fp, "fn": fn, "tn": tn, "unknown": unknown},
        metrics=metrics,
        matched_event_ids=sorted(predicted)[:5000],
        duration_ms=duration_ms,
        error=None if labelled else "Dataset has no malicious or benign labels",
        created_by=actor,
    )
    db.add(backtest)
    db.flush()
    return backtest


def create_version(
    db: Session, org_id: UUID, rule_id: UUID, notes: str | None, *, actor: str | None
) -> DetectionRuleVersion:
    rule = get_rule(db, org_id, rule_id, writable=True)
    highest = db.execute(
        select(func.coalesce(func.max(DetectionRuleVersion.version), 0)).where(
            DetectionRuleVersion.org_id == org_id, DetectionRuleVersion.rule_id == rule.id
        )
    ).scalar_one()
    version = DetectionRuleVersion(
        org_id=org_id,
        rule_id=rule.id,
        version=max(int(highest), rule.version) + 1,
        definition=rule.definition,
        status="draft",
        notes=notes,
        created_by=actor,
    )
    db.add(version)
    db.flush()
    return version


def approve_version(
    db: Session,
    org_id: UUID,
    version_id: UUID,
    payload: ApproveRequest,
    *,
    reviewer: str | None,
) -> DetectionRuleVersion:
    version = get_version(db, org_id, version_id)
    if version.status in {"approved", "rejected"}:
        raise Conflict(f"Version is already {version.status}")
    if reviewer and version.created_by and reviewer == version.created_by:
        raise Forbidden("A rule version cannot be approved by its author")
    backtest = get_backtest(db, org_id, payload.backtest_id)
    if backtest.rule_id != version.rule_id:
        raise ValidationFailure([{"field": "backtest_id", "message": "Backtest belongs to another rule"}])
    if backtest.definition_hash != _definition_hash(version.definition):
        raise Conflict("Backtest does not evaluate this exact definition")
    if backtest.status != "passed" or backtest.labelled_samples == 0:
        raise Conflict("Backtest has no labelled evidence", code="backtest_invalid")
    precision = float(backtest.metrics.get("precision", 0.0))
    recall = float(backtest.metrics.get("recall", 0.0))
    if precision < payload.min_precision or recall < payload.min_recall:
        raise Conflict(
            f"Backtest below approval thresholds (precision={precision}, recall={recall})",
            code="backtest_below_threshold",
            details=[
                {"field": "precision", "message": f"required >= {payload.min_precision}"},
                {"field": "recall", "message": f"required >= {payload.min_recall}"},
            ],
        )
    version.status = "approved"
    version.approved_by = reviewer
    version.approved_at = utcnow()
    version.backtest_id = backtest.id
    if payload.note:
        version.notes = payload.note
    db.flush()
    return version


def reject_version(
    db: Session, org_id: UUID, version_id: UUID, note: str, *, reviewer: str | None
) -> DetectionRuleVersion:
    version = get_version(db, org_id, version_id)
    if version.status == "approved":
        raise Conflict("Approved versions cannot be rejected; retire them instead")
    version.status = "rejected"
    version.notes = note
    version.approved_by = reviewer
    version.approved_at = utcnow()
    db.flush()
    return version


def promote_version(db: Session, org_id: UUID, rule_id: UUID, version_id: UUID, *, actor: str | None) -> DetectionRule:
    rule = get_rule(db, org_id, rule_id, writable=True)
    version = get_version(db, org_id, version_id)
    if version.rule_id != rule.id:
        raise ValidationFailure([{"field": "version_id", "message": "Version belongs to another rule"}])
    if version.status != "approved":
        raise Conflict("Only approved versions can be promoted", code="version_not_approved")
    rule.definition = version.definition
    rule.version = version.version
    rule.status = "production"
    version.created_by = version.created_by or actor
    others = db.execute(
        select(DetectionRuleVersion).where(
            DetectionRuleVersion.org_id == org_id,
            DetectionRuleVersion.rule_id == rule.id,
            DetectionRuleVersion.id != version.id,
            DetectionRuleVersion.status.in_(("draft", "testing", "approved")),
        )
    ).scalars()
    for other in others:
        other.status = "retired"
    db.flush()
    return rule


def lab_summary(db: Session, org_id: UUID) -> LabSummaryOut:
    datasets = db.execute(
        select(func.count()).select_from(DetectionDataset).where(DetectionDataset.org_id == org_id)
    ).scalar_one()
    backtests = db.execute(
        select(func.count()).select_from(DetectionBacktest).where(DetectionBacktest.org_id == org_id)
    ).scalar_one()
    status_rows = db.execute(
        select(DetectionRuleVersion.status, func.count())
        .where(DetectionRuleVersion.org_id == org_id)
        .group_by(DetectionRuleVersion.status)
    ).all()
    approved = db.execute(
        select(DetectionBacktest.metrics)
        .join(DetectionRuleVersion, DetectionRuleVersion.backtest_id == DetectionBacktest.id)
        .where(
            DetectionRuleVersion.org_id == org_id,
            DetectionRuleVersion.status.in_(("approved", "retired")),
        )
    ).scalars()
    precisions: list[float] = []
    recalls: list[float] = []
    for metrics in approved:
        precisions.append(float((metrics or {}).get("precision", 0.0)))
        recalls.append(float((metrics or {}).get("recall", 0.0)))
    latest = db.execute(
        select(DetectionBacktest.status)
        .where(DetectionBacktest.org_id == org_id)
        .order_by(DetectionBacktest.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    return LabSummaryOut(
        datasets=int(datasets),
        backtests=int(backtests),
        versions=sum(count for _, count in status_rows),
        versions_by_status={row[0]: row[1] for row in status_rows},
        approved_precision=round(sum(precisions) / len(precisions), 6) if precisions else 0.0,
        approved_recall=round(sum(recalls) / len(recalls), 6) if recalls else 0.0,
        latest_backtest_status=latest,
    )


def version_view(version: DetectionRuleVersion) -> VersionOut:
    return VersionOut.model_validate(version)
