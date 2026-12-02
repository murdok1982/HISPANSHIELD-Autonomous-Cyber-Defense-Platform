# PERFORMANCE BASELINE — 1.0 wave

- **Date:** 2026-12-02
- **Host:** Linux x86_64, 8 vCPU, 15 GB RAM, local SSD
- **PostgreSQL:** 18.6, local cluster
- **Python:** 3.12.16
- **Dataset:** 5 000 security events + 500 assets + 500 graph entities + 499 relationships
- **Command:** `HS_DATABASE_URL=... python3 scripts/benchmark_baseline.py --events 5000 --entities 500 --repeats 20`
- **Raw evidence:** `.factory/EVIDENCE/performance/baseline.json`
- **Rule:** measurements are from one host and one run. They are a baseline, not
  an SLA. 100 000 events/assets was **NOT RUN** in this environment.

## 1. Event ingestion

| Metric | Result |
| :--- | ---: |
| Events inserted (batches of 500) | 5 000 |
| Wall time | 0.44 s |
| Throughput | **≈ 11 362 events/s** |

This measures bulk `INSERT` into `security_events`, not the full HTTP ingest path
(parsing, HMAC, dedupe, detection). HTTP ingest limits are covered by separate
security tests.

## 2. Query latency (20 repetitions)

| Query | p50 | p95 | max |
| :--- | ---: | ---: | ---: |
| Count by organization | 1.66 ms | 2.24 ms | 4.99 ms |
| Recent 50 events | 1.71 ms | 2.02 ms | 5.05 ms |
| Severity aggregation | 1.68 ms | 2.00 ms | 2.85 ms |
| `ILIKE` message search | 1.75 ms | 1.97 ms | 3.02 ms |

The `ILIKE` search is used deliberately to expose the known gap: PostgreSQL FTS
is indexed but not used by every search path. At 5 000 rows the cost is
acceptable; at 100 000+ it must be replaced by the existing FTS index (or a
trigram index) and measured again.

## 3. Knowledge graph

| Metric | Result |
| :--- | ---: |
| Entities + relationships built | 500 / 499 |
| Build wall time | 2.07 s |
| Upsert throughput | ≈ 241 relationships/s |
| Traversal depth 2 (out) | p50 3.92 ms, p95 5.84 ms |
| Graph stats endpoint | p50 52.6 ms, p95 56.1 ms |

`/graph/stats` is the slowest new read path because it computes counts,
contradictions and JSONB array checks. It is acceptable for an operational
dashboard at this scale; caching or materialized counters are required before
advertising tens of thousands of entities.

## 4. Earlier suites (retained, not re-measured here)

| Gate | Previous evidence | This wave |
| :--- | :--- | :--- |
| Backend suite | 669 passed / 291.9 s | **710 passed / 270.4 s** |
| Edge suite | 92 passed | not re-run |
| Frontend unit | 36 passed | **36 passed** |
| Frontend build | PASS | **PASS** (11.8 s) |
| Backup/restore | PASS (dry run) | not re-run |
| 5k/100k benchmark | NOT RUN | **5k measured, 100k NOT RUN** |

## 5. Scaling risks not yet measured

1. 100 000 events and 100 000 assets; partitioning and retention.
2. Concurrent ingest + detection + graph projection.
3. Dead-letter and lease recovery under worker saturation.
4. Edge offline queue at high telemetry volume.
5. Deep graph traversal on high-degree nodes (bounded, but degree-dependent).
6. DPIA/compliance aggregation over many assessments.
7. Detection backtests over 10 000 events with complex regex rules.

## 6. Conclusion

The 5k baseline is healthy for a pilot. It does **not** justify a production
scale claim. The release gate for 100k and partitioning remains open.
