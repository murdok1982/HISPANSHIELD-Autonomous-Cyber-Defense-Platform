"""Read-only handlers available to the durable agent runtime.

Every handler is deterministic, tenant scoped and side-effect free. There is no
handler that executes a defensive action, mutates an asset or calls an LLM; the
runtime is an evidence-gathering layer, not an execution path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.assets import Asset, Vulnerability
from app.models.incidents import Incident
from app.models.reasoning import ReasoningEvidence
from app.models.ti import ThreatIndicator


@dataclass
class HandlerResult:
    summary: str
    data: dict
    evidence: list[dict] = field(default_factory=list)


def inventory_snapshot(db: Session, org_id: UUID, payload: dict) -> HandlerResult:
    total = db.execute(
        select(func.count()).select_from(Asset).where(Asset.org_id == org_id, Asset.deleted_at.is_(None))
    ).scalar_one()
    critical = db.execute(
        select(func.count())
        .select_from(Asset)
        .where(Asset.org_id == org_id, Asset.deleted_at.is_(None), Asset.criticality >= 4)
    ).scalar_one()
    rows = db.execute(
        select(Asset.kind, func.count()).where(Asset.org_id == org_id, Asset.deleted_at.is_(None)).group_by(Asset.kind)
    ).all()
    samples = list(
        db.execute(
            select(Asset)
            .where(Asset.org_id == org_id, Asset.deleted_at.is_(None), Asset.criticality >= 4)
            .order_by(Asset.criticality.desc(), Asset.name.asc())
            .limit(10)
        ).scalars()
    )
    return HandlerResult(
        summary=f"{total} assets, {critical} high/critical",
        data={
            "total_assets": total,
            "critical_assets": critical,
            "by_kind": {row[0]: row[1] for row in rows},
            "samples": [
                {"id": str(asset.id), "name": asset.name, "kind": asset.kind, "criticality": asset.criticality}
                for asset in samples
            ],
        },
        evidence=[{"type": "inventory", "assets": total, "critical": critical}],
    )


def threat_indicators(db: Session, org_id: UUID, payload: dict) -> HandlerResult:
    total = db.execute(
        select(func.count()).select_from(ThreatIndicator).where(ThreatIndicator.org_id == org_id)
    ).scalar_one()
    active = db.execute(
        select(func.count())
        .select_from(ThreatIndicator)
        .where(ThreatIndicator.org_id == org_id, ThreatIndicator.active.is_(True))
    ).scalar_one()
    rows = db.execute(
        select(ThreatIndicator.severity, func.count())
        .where(ThreatIndicator.org_id == org_id, ThreatIndicator.active.is_(True))
        .group_by(ThreatIndicator.severity)
    ).all()
    return HandlerResult(
        summary=f"{active}/{total} indicators active",
        data={"total": total, "active": active, "by_severity": {row[0]: row[1] for row in rows}},
        evidence=[{"type": "threat_intel", "active": active}],
    )


def open_incidents(db: Session, org_id: UUID, payload: dict) -> HandlerResult:
    rows = db.execute(
        select(Incident.status, func.count()).where(Incident.org_id == org_id).group_by(Incident.status)
    ).all()
    open_count = sum(count for status, count in rows if status not in {"closed", "recovered"})
    samples = list(
        db.execute(
            select(Incident)
            .where(Incident.org_id == org_id, Incident.status.not_in(("closed", "recovered")))
            .order_by(Incident.severity.desc(), Incident.detected_at.desc())
            .limit(10)
        ).scalars()
    )
    return HandlerResult(
        summary=f"{open_count} open incidents",
        data={
            "by_status": {row[0]: row[1] for row in rows},
            "open": open_count,
            "samples": [
                {
                    "id": str(incident.id),
                    "ref": incident.ref,
                    "severity": incident.severity,
                    "status": incident.status,
                }
                for incident in samples
            ],
        },
        evidence=[{"type": "incidents", "open": open_count}],
    )


def exposed_assets(db: Session, org_id: UUID, payload: dict) -> HandlerResult:
    rows = db.execute(
        select(Vulnerability, Asset)
        .join(Asset, Asset.id == Vulnerability.asset_id)
        .where(
            Vulnerability.org_id == org_id,
            Asset.org_id == org_id,
            Asset.deleted_at.is_(None),
            Asset.criticality >= 4,
            Vulnerability.status.in_(("open", "reopened")),
        )
        .order_by(Vulnerability.priority_score.desc())
        .limit(20)
    ).all()
    return HandlerResult(
        summary=f"{len(rows)} high-impact exposed findings",
        data={
            "findings": [
                {
                    "vulnerability_id": str(vulnerability.id),
                    "asset_id": str(asset.id),
                    "asset": asset.name,
                    "cve": vulnerability.cve_id,
                    "priority_score": vulnerability.priority_score,
                }
                for vulnerability, asset in rows
            ]
        },
        evidence=[{"type": "vulnerabilities", "findings": len(rows)}],
    )


def reasoning_summary(db: Session, org_id: UUID, payload: dict) -> HandlerResult:
    from app.modules.reasoning.service import summary as reasoning_summary_service

    result = reasoning_summary_service(db, org_id)
    return HandlerResult(
        summary=f"{result.claims_total} claims, {result.contradictions} contradictions",
        data=result.model_dump(),
        evidence=[{"type": "reasoning", "claims": result.claims_total}],
    )


def graph_summary(db: Session, org_id: UUID, payload: dict) -> HandlerResult:
    from app.modules.graph.service import stats as graph_stats

    result = graph_stats(db, org_id)
    return HandlerResult(
        summary=f"{result.entities} entities, {result.relationships_active} active relationships",
        data=result.model_dump(),
        evidence=[{"type": "knowledge_graph", "entities": result.entities}],
    )


def evidence_inventory(db: Session, org_id: UUID, payload: dict) -> HandlerResult:
    total = db.execute(
        select(func.count()).select_from(ReasoningEvidence).where(ReasoningEvidence.org_id == org_id)
    ).scalar_one()
    rows = db.execute(
        select(ReasoningEvidence.kind, func.count())
        .where(ReasoningEvidence.org_id == org_id)
        .group_by(ReasoningEvidence.kind)
    ).all()
    return HandlerResult(
        summary=f"{total} evidence items",
        data={"total": total, "by_kind": {row[0]: row[1] for row in rows}},
        evidence=[{"type": "evidence", "total": total}],
    )


HANDLERS = {
    "inventory_snapshot": inventory_snapshot,
    "threat_indicators": threat_indicators,
    "open_incidents": open_incidents,
    "exposed_assets": exposed_assets,
    "reasoning_summary": reasoning_summary,
    "graph_summary": graph_summary,
    "evidence_inventory": evidence_inventory,
}

HANDLER_NAMES = tuple(sorted(HANDLERS))

HANDLER_DESCRIPTIONS = {
    "inventory_snapshot": "Asset totals, criticality and per-kind inventory summary",
    "threat_indicators": "Active threat indicators and severity distribution",
    "open_incidents": "Open incident workload and highest-severity cases",
    "exposed_assets": "High-criticality assets with open vulnerabilities",
    "reasoning_summary": "Evidence-reasoning quality counters",
    "graph_summary": "Temporal knowledge graph coverage and conflicts",
    "evidence_inventory": "Reasoning evidence inventory by kind",
}
