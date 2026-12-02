# Deployment guide — HISPANSHIELD

> **Honesty note:** the manifests below are maintained and statically validated.
> A real Docker/Kubernetes rollout was **not executed** in this environment
> because Docker is absent. Do not treat this guide as proof of runtime success.

## 1. Local development

```bash
cp .env.example .env
# replace all CHANGE_ME values
cd backend
uv venv --python 3.12
uv pip install -e '.[dev]'
alembic upgrade head
uvicorn app.main:app --reload --port 8080
```

Frontend:

```bash
cd frontend
npm ci
npm run dev
```

## 2. Required production settings

| Variable | Requirement |
| :--- | :--- |
| `HS_ENV` | `production` |
| `HS_SECRET_KEY` | ≥ 32 random bytes |
| `HS_ENCRYPTION_KEY` | Fernet key |
| `HS_DATABASE_URL` | PostgreSQL DSN (psycopg3) |
| `HS_AUDIT_HMAC_KEY` | separate custody, ≥ 32 bytes |
| `HS_AUDIT_REQUIRE_HMAC` | `true` |
| `HS_COOKIE_SECURE` | `true` |
| `HS_ALLOWED_ORIGINS` | explicit HTTPS origins |
| `HS_FORWARDED_ALLOW_IPS` | trusted proxy only (never `*`) |

## 3. Compose

`deploy/compose/docker-compose.yml` runs PostgreSQL, the API, the worker and the
edge-facing services. Secrets must be provided through an env file or secret
store, never committed.

## 4. Kubernetes

```bash
./deploy/k8s/render.sh /path/to/values.env > /tmp/rendered.yaml
python3 scripts/validate_deploy.py /tmp/rendered.yaml
kubectl apply -f /tmp/rendered.yaml
```

The validator rejects unrendered placeholders, mutable image tags and missing
security controls. Runtime rollout, upgrade, rollback and disaster recovery must
be rehearsed in a real cluster before any production claim.

## 5. Workers

- `python -m app.workers.runtime` — playbooks, connectors, outbox.
- `python -m app.workers.agent_runtime_worker` — durable read-only agent
  investigations, lease recovery and DLQ handling.
- `python -m app.workers.syslog_receiver` — optional syslog listener.

## 6. Backup / restore

Use `scripts/backup.sh` and `scripts/restore.sh`. Backups are `0700/0600` and
must be encrypted in production. A dry-run was executed in the previous evidence
pack; re-run it against your own deployment and store the report.

## 7. Air-gapped operation

Air-gapped installation is still **NOT VERIFIED** in this wave. Required work:
offline image bundle, checksum manifest, local model bundle, offline SBOM and a
documented key ceremony.
