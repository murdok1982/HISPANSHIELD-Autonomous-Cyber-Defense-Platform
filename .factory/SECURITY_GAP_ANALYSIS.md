# SECURITY GAP ANALYSIS — 1.0 wave

- **Date:** 2026-12-02
- **Baseline:** 0.1.3 (`000826c`) + this wave
- **Method:** adversarial design review of every new route/table plus executable
  security tests already in the suite (tenant isolation, authority, validation).
- **Severity:** CRITICAL / HIGH / MEDIUM / LOW.

## 1. New attack surface

| Surface | Exposure | Controls implemented | Residual risk |
| :--- | :--- | :--- | :--- |
| Knowledge graph writes | Authenticated `graph:write` | tenant scoping, strict schemas, bounded JSON, stable keys, no LLM, versioned rows | An authorized insider can flood the graph with low-value entities; no per-tenant quota yet (MEDIUM) |
| Graph traversal | `graph:read` | depth ≤ 4, nodes ≤ 500, edge cap 5 000, tenant filter, as-of filter | CPU cost grows with degree; no dedicated rate limit (LOW) |
| Graph projection | `graph:write` | bounded 5 000/source, idempotent, reads only existing inventory | Large tenants can still trigger expensive projection; run on demand (LOW) |
| Claims/evidence | `reasoning:write` | external citations HTTPS-only, no fetch/SSRF, SHA-256 required for documents/external, bounded lists, untrusted flag | A caller can supply a hash that does not correspond to a real artefact; hash is integrity evidence only when compared to a trusted source (MEDIUM) |
| Claim review | `reasoning:review` | author ≠ reviewer, grounded facts only, contradicted claims blocked | Identity is the platform account; shared accounts would break separation (MEDIUM, operational) |
| Agent runtime | `agent_runtime:write/run` | read-only handler allowlist, A0/A1 only, step/tool/time/token budgets, leases, idempotency, DLQ, no broker access | No global concurrency quota across executions; an authorized user can enqueue many bounded jobs (MEDIUM) |
| Runtime handler output | Response body | output keyed by step, bounded to 200 steps, evidence capped 50/step | Sensitive inventory metadata is returned to authorized tenant users (LOW) |
| Detection datasets | `detection:write` | event IDs must belong to tenant, max 10 000, labels subset, unique names | Label quality is human-controlled; data poisoning is a governance risk (MEDIUM) |
| Backtests | `detection:write` | rule definition validated/bounded, events capped, time measured | Rule evaluation over 10k events has no explicit wall-clock timeout; regex is length/nested-quantifier checked (LOW) |
| Version approval | `detection:approve` | author ≠ approver, backtest hash binding, minimum precision/recall, no auto-deploy | Reviewer can approve a statistically weak but passing dataset; dataset provenance is logged but not certified (MEDIUM) |
| Promotion | `detection:deploy` | explicit endpoint, approved version only, audit | A user with deploy but not approve can promote any already-approved version (expected SoD) |
| NIS2 tracker | `compliance:write` | sequential stages, deadline computation, late flag, tenant scope | No external authority integration; late notifications depend on human action (LOW) |
| RoPA/DPIA | `compliance:write` | lawful basis enum, transfer safeguards, security measures, expiry | DPIA approver independence is per actor identity; no cryptographic signature (MEDIUM) |
| Evidence expiry | `compliance:assess` | evidence must belong to tenant, link scoped, expiry states | `verified=true` is an assertion by a user, not automated proof (MEDIUM) |
| Legal hold | `compliance:write` | one active hold per target, explicit release, fail-closed service guard, audit | A database superuser can still delete rows; holds are application-level controls (HIGH if DB custody is weak) |
| Evidence manifest | `incident:write/read` | hash-addressed, HMAC signature when key present, recomputes evidence hashes, detects drift | Without `HS_AUDIT_HMAC_KEY` manifests are unsigned; signature key custody remains external (HIGH residual until key custody is operational) |
| Audit anchors | `audit:verify` | canonical payload hash, checkpoint signature, mismatch/failed states | Platform cannot verify the external copy still exists; WORM retention is operational (MEDIUM) |
| Trust summary | `audit:verify` | no secrets returned, config flags only | Reveals deployment configuration to auditors (LOW) |
| Build info | `audit:verify` | version/migrations/SBOM names | Repository path/SBOM names disclosed (LOW) |

## 2. Cross-cutting checks

| Control | Status | Evidence |
| :--- | :--- | :--- |
| Tenant isolation on every new route | PASS (new tests) | cross-tenant 404/empty lists in graph, reasoning, runtime, detection, forensics, compliance, trust |
| Deny-by-default permissions | PASS | new permission keys added to RBAC; org roles mapped explicitly |
| No LLM in authorization/scoring | PASS | graph/backtest/approval/runtime are deterministic |
| No privileged action from agents | PASS | runtime handler registry contains only read queries |
| Fail-closed authorization | PASS (existing) | `policy_engine` fail-closed + tests retained |
| Input bounds (JSON size, list length, UUID) | PASS | Pydantic `StrictModel` with `extra=forbid`; explicit caps |
| SQL injection | PASS | SQLAlchemy parameterized queries; no string interpolation of user input |
| SSRF | PASS for new code | no outbound requests; external citations are validated but not fetched |
| Secret leakage in audit | PASS | `append_audit` redacts secret-bearing keys; new audit payloads contain no secrets |
| CSV injection | PASS (existing) | `csv_safe` retained |
| Audit integrity of new actions | PASS | all mutations call `ctx.audit`; chain tests still pass |
| OpenAPI exposure in production | PASS | disabled when `is_production` |
| Dependency vulnerabilities | NOT RE-RUN this wave | previous pip-audit/npm audit clean; must be re-run in release gate |

## 3. Open findings requiring action

| ID | Severity | Finding | Required action | Status |
| :--- | :--- | :--- | :--- | :--- |
| SEC-1.0-01 | HIGH | Evidence manifest signature depends on `HS_AUDIT_HMAC_KEY`; without key custody it is unsigned. | Operate KMS/HSM or WORM key custody; make production startup require it (already required by config) and test real rotation. | OPEN (operational) |
| SEC-1.0-02 | HIGH | Legal hold and manifests are application controls; a DB superuser can bypass them. | Restrict DB ownership, enable WORM/immutable backups, separate audit key custody, document break-glass. | OPEN (operational) |
| SEC-1.0-03 | MEDIUM | Runtime has no global concurrency/tenant quota beyond per-execution budgets. | Add a token-bucket per organization/worker; test saturation. | OPEN |
| SEC-1.0-04 | MEDIUM | Claim evidence hashes are caller-supplied; no trusted collector signature. | Add collector identity/signature and source verification for high-assurance facts. | OPEN |
| SEC-1.0-05 | MEDIUM | DPIA approval relies on account identity, not cryptographic signature. | Add signed approval artefacts bound to user keys or external IdP assertions. | OPEN |
| SEC-1.0-06 | MEDIUM | Detection approval can pass on a small dataset; no minimum sample size enforced. | Enforce configurable minimum labelled samples and dataset provenance review. | OPEN |
| SEC-1.0-07 | MEDIUM | External audit anchor persistence cannot be verified by the platform. | Add periodic re-fetch/verification job for HTTP/ledger anchors and WORM inventory reconciliation. | OPEN |
| SEC-1.0-08 | LOW | Graph/detection lab endpoints have no dedicated rate limits. | Add per-route quotas and payload-cost accounting. | OPEN |

## 4. Not introduced

- No OT/ICS write, firmware or control action.
- No autonomous privilege escalation.
- No LLM-generated authorization decision.
- No new outbound network path in the new engines.
- No secret values written to audit, logs or API responses.
