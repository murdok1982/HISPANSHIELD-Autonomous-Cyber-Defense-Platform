# IMPLEMENTATION INVENTORY — HISPANSHIELD 1.0 wave

- **Date:** 2026-12-02
- **Scope:** capabilities implemented in this wave, with route/table/test status.
- **Status vocabulary:** `VERIFIED` (executed test), `IMPLEMENTED` (code wired,
  test pending/partial), `PARTIAL`, `ROADMAP`, `UNSUPPORTED`, `PASSIVE_ONLY`.

## 1. New backend modules

| Engine | Module | API prefix | Tables | Status | Tests |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 05 Knowledge graph | `app/modules/graph` | `/api/v1/graph` | `kg_entities`, `kg_entity_revisions`, `kg_entity_aliases`, `kg_relationships` | **VERIFIED** | `test_graph.py` (7) |
| 07 Evidence reasoning | `app/modules/reasoning` | `/api/v1/reasoning` | `reasoning_claims`, `reasoning_evidence`, `claim_evidence_links` | **VERIFIED** | `test_reasoning.py` (6) |
| 06 Durable agent runtime | `app/modules/agent_runtime` | `/api/v1/agent-runtime` | `agent_executions`, `agent_execution_steps`, `agent_execution_events` | **VERIFIED** | `test_agent_runtime.py` (7) |
| 03 Detection laboratory | `app/modules/detection_lab` | `/api/v1/siem/lab`, `/api/v1/siem/rules/{id}/versions` | `detection_datasets`, `detection_rule_versions`, `detection_backtests` | **VERIFIED** | `test_detection_lab.py` (5) |
| 16 Compliance intelligence | `app/modules/compliance/intel_*` | `/api/v1/compliance/nis2`, `/ropa`, `/dpia`, `/evidence-expiry` | `nis2_notifications`, `processing_activities`, `dpia_assessments`, `control_evidence_links` (+expiry columns) | **VERIFIED** | `test_compliance_intel.py` (6) |
| 15 Forensic governance | `app/modules/forensics/governance.py` | `/api/v1/forensics/legal-holds`, `/manifests` | `legal_holds`, `evidence_manifests` | **VERIFIED** | `test_forensic_governance.py` (5) |
| Trust layer | `app/modules/trust` | `/api/v1/trust` | `audit_checkpoint_anchors` | **VERIFIED** | `test_trust.py` (5) |

New migrations: `0017`–`0023` (7 migrations, all applied and import-checked).

## 2. Capability matrix (honest)

| Capability | Status | Evidence / limitation |
| :--- | :--- | :--- |
| Temporal graph with validity, provenance, versioning, merges | **VERIFIED** | `test_graph.py`; PostgreSQL only, no Neo4j |
| Graph traversal, as-of queries, attack paths, contradictions | **VERIFIED** | bounded depth ≤ 4 / nodes ≤ 500; assert/deny polarity |
| Inventory projection (assets, vulns, incidents, indicators) | **VERIFIED** | idempotent, bounded 5 000 per source |
| Claims with fact/observed/inference/hypothesis/unknown | **VERIFIED** | `test_reasoning.py` |
| Citation validation and grounding | **VERIFIED** | external HTTPS + SHA-256 required; no network fetch performed |
| Independent claim review (author ≠ reviewer) | **VERIFIED** | enforced in service and tested |
| Durable execution with leases/checkpoints/budgets | **VERIFIED** | restart recovery via expired-lease test |
| Agent retry, dead-letter and reconcile | **VERIFIED** | deterministic read-only handlers only |
| Supervisor/specialised agent catalog | **PARTIAL** | 16 agents exist; runtime executes typed read-only plans, not free-form multi-agent loops |
| Detection datasets + precision/recall/F1/FPR/FNR | **VERIFIED** | event-level evaluation, threshold windows supported |
| Rule version approval + explicit promotion | **VERIFIED** | approval bound to definition hash and independent reviewer |
| NIS2 24h/72h/1-month tracker | **VERIFIED** | computed deadlines, late flag; no external authority submission |
| RoPA / DPIA | **VERIFIED** | DPIA requires submitter + distinct approver |
| Control evidence expiry/gaps | **VERIFIED** | existing assessments integrated |
| Legal hold + signed evidence manifest | **VERIFIED** | manifest signature only when audit HMAC key is configured |
| External audit checkpoint anchors | **VERIFIED** | local binding verified; external WORM persistence not inspectable |
| Trust summary / build info | **VERIFIED** | migration head vs current, SBOM artefacts, honest `not_run_in_runtime` |
| Cloud CSPM (AWS/Azure/GCP/OpenStack) | **ROADMAP** | no read-only cloud adapters in this wave; do not claim operational |
| OT/ICS protocol matrix (Modbus, DNP3, OPC UA, S7, …) | **PASSIVE_ONLY / ROADMAP** | existing passive inventory only; no write path, no new protocol claims |
| Edge signed bundles / certificate rotation | **PARTIAL** | existing SQLite WAL + HMAC; firmware/bundle signing still roadmap |
| Model registry evaluation / drift | **PARTIAL** | registry/model management exists; drift and evaluation lab not implemented |
| Hybrid RAG (BM25 + RRF + reranker) | **ROADMAP** | current RAG remains local hash embedding retrieval |
| Scientific evaluation lab (AI metrics) | **ROADMAP** | detection metrics implemented; AI groundedness/hallucination dataset lab remains roadmap |
| Supply-chain manifest + artifact signing | **PARTIAL** | SBOM evidence exists; release manifest/script added, signing key ceremony not executed |
| Docker/Kubernetes runtime | **NOT RUN** | Docker absent in this environment |
| 100k event/asset benchmark | **NOT RUN** | 5k benchmark executed; 100k still pending |
| External independent review | **NOT RUN** | internal adversarial review only |

## 3. Frontend workspaces added

| Route | Page | Data source | Status |
| :--- | :--- | :--- | :--- |
| `/knowledge-graph` | `KnowledgeGraph.tsx` | `/graph/*` | VERIFIED build + API contract |
| `/reasoning` | `Reasoning.tsx` | `/reasoning/*` | VERIFIED build |
| `/agent-runtime` | `AgentRuntime.tsx` | `/agent-runtime/*`, `/agents` | VERIFIED build |
| `/detection-lab` | `DetectionLab.tsx` | `/siem/lab/*`, `/siem/rules` | VERIFIED build |
| `/compliance-intel` | `ComplianceIntel.tsx` | `/compliance/nis2|ropa|dpia|evidence-expiry` | VERIFIED build |
| `/trust` | `TrustCenter.tsx` | `/trust/*` | VERIFIED build |

All pages implement loading, empty, error and degraded states; tables are
responsive and keyboard reachable; no mock/fabricated production data is used.

## 4. Endpoint additions (approximately)

- Graph: 13 routes.
- Reasoning: 14 routes.
- Agent runtime: 10 routes.
- Detection lab: 12 routes.
- Forensics governance: +6 routes.
- Compliance intelligence: 18 routes.
- Trust: 7 routes.

Exact counts are recomputed by `scripts/factory_metrics.py`; documentation does
not invent endpoint numbers.

## 5. What was deliberately not done

- No write/control capability for OT/ICS.
- No LLM authority for scoring, approvals or execution.
- No new database or microservice split.
- No destructive migration or data reset.
- No claim of certification, compliance or production readiness.
