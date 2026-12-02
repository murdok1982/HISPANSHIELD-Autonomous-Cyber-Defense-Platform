# Autonomy governance — HISPANSHIELD

## 1. Levels

| Level | Meaning | Status |
| :--- | :--- | :--- |
| A0 | Observe only, no proposed action | Implemented |
| A1 | Recommend actions; human decides | Implemented |
| A2 | Execute low-impact actions after deterministic policy checks | Implemented for catalogued actions only |
| A3 | Execute with approval binding and post-verification | Implemented for catalogued actions |
| A4 | High-impact autonomy | **Not enabled**; no A4 action is promoted |

## 2. Non-negotiable chain

```
request -> policy evaluation -> approval (if required) -> broker -> adapter
        -> independent verification -> audit
```

- The broker is the only privileged execution path.
- MCP tools cannot bypass the broker.
- Policy errors fail closed; they never become implicit authorization.
- Approvals are bound to organization, actor, action, target, parameters,
  connector and policy version, and can be single-use.
- A success is not an HTTP 200: verification of state is required, otherwise the
  result is `UNVERIFIED`.

## 3. Guardrails

Existing and tested: action catalogue, blast radius, cooldowns, budgets, change
freeze, kill switches, target allowlists, rate limits and audit chain. The new
agent runtime adds per-execution budgets, leases and a dead-letter queue, but it
**only runs read-only handlers**.

## 4. Agent runtime separation

The durable agent runtime is an analytical system:

- no broker access;
- no write-capable handler;
- no self-modification of autonomy;
- no infinite loops: step/time/tool budgets are enforced;
- every step is persisted and auditable.

## 5. Open governance work

- Global per-organization concurrency quota for analytical executions.
- Cryptographic approval signatures bound to an IdP or hardware key.
- A formal A4 contract before any A4 action is enabled.
- Periodic external review of the action catalogue and policy versions.
