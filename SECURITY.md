# Security policy

## Supported versions

Only the latest release candidate receives security fixes during evaluation.

## Reporting a vulnerability

Do **not** open a public issue. Send a report to the security contact configured
by your deployment (`HS_SUPPORT_EMAIL`) or `security@hispanshield.eu` once the
corporate mailbox is established.

Include: affected version/commit, component, reproduction steps, impact,
proof-of-concept (non-destructive), and whether the issue affects tenant
isolation, authentication, the autonomy guardrails or audit integrity.

We aim to acknowledge within 3 business days and to provide a remediation plan
within 10 business days for critical/high findings.

## Scope and safe harbour

Testing is authorized only against your own deployment with written approval.
Do not test third-party systems, do not run destructive OT/IoT operations, and
do not exfiltrate real personal data. Use the demo organization and synthetic
data for research.

## Security architecture summary

- Zero Trust between browser, API, workers and connectors.
- First-run `POST /setup` is public only while no organization exists; it is
  rate-limited and can require `X-Setup-Token` via `HS_SETUP_TOKEN` (recommended).
- Session cookies: HttpOnly, Secure (production), SameSite=Strict, 30-minute idle timeout (configurable);
  CSRF double submit; TOTP MFA with single-use recovery codes (Argon2id-hashed,
  shown once); active-session listing and revocation; Argon2id password hashing;
  login throttling and distributed-only account lockout.
- RBAC with 10 roles; tenant scoping on every tenant-owned query; cross-tenant
  access returns 404. Platform administrators need a justified, ticketed,
  time-boxed break-glass grant to access another organization. When a second
  platform administrator exists, the grant must be approved by that different
  administrator (dual control); `switch-org` never creates grants implicitly.
- Secrets encrypted at rest (Fernet) and never returned by the API. Ingestion
  tokens are accepted in the `Authorization` header by default; the legacy URL
  path is deprecated and redacted from application logs.
- SSRF protection resolves and validates the destination at connection time
  (pinned DNS, no redirects); cloud metadata is always blocked. Local AI
  providers are limited to the operator's `HS_AI_PRIVATE_ALLOWED_CIDRS`
  allow-list; external providers require HTTPS, an EU `data_region` and explicit
  platform + tenant opt-in.
- Append-only audit chain (per organization) whose hash covers request id, IP,
  user agent and actor email. New records use HMAC-SHA256 v3 with a key held
  outside PostgreSQL and a key id for rotation; signed checkpoints anchor the
  chain. Production refuses to start without `HS_AUDIT_REQUIRE_HMAC=true`.
  Historical v1/v2 chains remain verifiable. Checkpoints must be exported to
  external/WORM storage to survive an attacker who controls both the key and
  the database.
- Defensive actions: catalogue + policy engine + approval + execution broker +
  verification + rollback + kill switches, with deterministic budgets, cooldowns,
  freeze windows and blast-radius limits. The LLM never holds execution
  authority. Playbook compensation steps require the same permissions as direct
  steps.
- OT/IoT passive by default; dangerous action classes are hard-forbidden.
- Durable worker process (playbooks + connector sync + outbox + idempotency
  cleanup) deployed in Compose/K8s; readiness verifies database, migrations,
  playbook queue and outbox backlog. Outbox consumers are at-least-once and
  notification delivery is idempotent by source event id.
- SSE `/events/stream` requires `event:read`, filters by tenant and resumes with
  `Last-Event-ID`; the frontend falls back to polling.
- Supply chain: exact pins in `pyproject.toml`, `pip-audit`, `bandit`, gitleaks
  configuration, SBOM generation and container image scanning guidance in CI.
  The scans were not all executed in the 0.1.2 host; see
  `docs/implementation-status.md`.

## Known limitations of this evaluation build

- Docker and Kubernetes manifests are provided but were not runtime-executed in
  the build environment (no Docker daemon). Validate them in your platform.
- The audit chain is hash-chained but **not keyed with an external HSM key**; a
  database owner could recompute a forged chain. Ship the audit stream to an
  append-only external sink for high-assurance deployments.
- Break-glass uses dual control whenever a second platform administrator exists.
  A single-administrator deployment self-approves the grant (justification,
  ticket, TTL and audit still apply); provision at least two administrators.
- `allow_legacy_hmac=true` on an ingest source re-enables body-only HMAC and
  weakens replay protection. It is disabled by default.
- The legacy `/api/v1/ingest/{token}` path remains for compatibility; the token
  is redacted from application logs but reverse proxies may still record URLs.
  Use `POST /api/v1/ingest` with `Authorization: Bearer`.
- No external IdP (Keycloak/OIDC federation) is wired by default; local
  authentication is implemented. Keycloak connector covers administrative
  actions, not SSO login.
- The MVP uses PostgreSQL for search, queues and vectors instead of
  OpenSearch/Kafka/Qdrant/Temporal. This reduces operational surface; scale-out
  requires the extension points documented in the ADRs.
- Local AI requires an operator-provided model runtime. Without one, AI
  endpoints return an explicit unavailability error.

## 1.0 engine wave — additional security notes

### New trusted boundaries

- **Knowledge graph:** org-scoped entities/relationships, bounded traversal
  (depth ≤ 4, nodes ≤ 500), explicit assert/deny contradictions. An authorized
  insider can still add low-confidence data; evidence references are required
  for high-quality graph edges but not cryptographically signed.
- **Evidence reasoning:** external citations must be HTTPS and SHA-256 pinned,
  but the platform never fetches them (no SSRF). A claim fact cannot be accepted
  without valid support; the author cannot approve their own claim.
- **Agent runtime:** only deterministic read-only handlers exist. It has no
  broker access, no action catalogue and no write path. Executions are bounded by
  steps, tool calls, seconds and tokens; leases and DLQ prevent infinite loops.
- **Detection laboratory:** approval is bound to the exact definition hash of a
  backtest; promotion is a separate explicit action; no auto-deploy.
- **Forensics:** legal holds fail closed in service helpers; manifests are
  HMAC-signed only when `HS_AUDIT_HMAC_KEY` is configured. Legal holds do not
  protect against a database superuser — restrict DB ownership and use WORM.
- **Trust center:** external anchors prove the canonical checkpoint payload and
  signature locally; they cannot prove the external copy still exists.

### Reporting focus for this wave

Please report if you can: cross-tenant access on any new route, approval bypass,
runtime reachability of a privileged action, citation spoofing, manifest
signature bypass, legal-hold bypass at the application layer, or detection
promotion without an approved matching backtest.
