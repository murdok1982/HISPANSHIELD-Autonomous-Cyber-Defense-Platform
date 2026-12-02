# Disaster recovery — HISPANSHIELD

## 1. Objectives

| Objective | Target (proposed, not a certified SLA) |
| :--- | :--- |
| RPO (database) | ≤ 15 minutes with WAL archiving / continuous backup |
| RTO (API) | ≤ 60 minutes for a documented, rehearsed restore |
| Edge outage | store-and-forward, no silent telemetry loss |

Targets are engineering goals. They become commitments only after a real
restore/rollback rehearsal in the target environment.

## 2. Failure modes and response

| Failure | Detection | Response |
| :--- | :--- | :--- |
| PostgreSQL unavailable | `/readyz` 503, DB errors | fail closed, alert, restore/HA failover |
| Migration drift | `/readyz` reports head/current mismatch | stop rollout, run the approved migration |
| Worker crash mid-execution | expired lease in `agent_executions` | worker recovers lease; completed steps are not repeated |
| Audit chain divergence | `/trust/summary`, `/audit/verify` | isolate writes, restore from WORM/checkpoint, investigate |
| External anchor lost | periodic anchor check (roadmap) | re-export checkpoint, re-anchor, incident |
| Edge disconnected | gateway health + sync cursor | keep SQLite WAL buffering, reconcile on reconnect |
| Key compromise | audit HMAC failure / key rotation event | rotate keys, verify historical chain with previous keys |
| Evidence tampering | manifest drift | preserve originals, open case, legal hold, do not overwrite |

## 3. Restore procedure

1. Stop API and workers (fail closed).
2. Restore the database from the latest verified encrypted backup.
3. Restore evidence files separately; verify SHA-256 manifest and chain.
4. Run `alembic upgrade head` only with the release's approved migrations.
5. Verify audit chain and checkpoints (`/trust/summary`).
6. Start workers; verify outbox and dead-letter queues drain.
7. Reconcile edge gateways and confirm no telemetry gap.
8. Record the exercise in `.factory/EVIDENCE/backup-restore/`.

## 4. Rollback

Application rollback is a redeploy of the previous signed image. Database
rollback uses the documented Alembic downgrade only when explicitly tested;
destructive downgrades are forbidden without a backup and an approval.

## 5. Current evidence

A previous dry-run validated backup → restore → counts → audit chain → API smoke
test (`.factory/EVIDENCE/backup-restore/REPORT.md`). This wave did not re-execute
a production-scale restore. Docker/Kubernetes disaster recovery remains
**NOT RUN**.
