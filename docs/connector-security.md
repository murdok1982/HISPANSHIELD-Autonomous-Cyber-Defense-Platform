# Connector security — HISPANSHIELD

## 1. Trust model

Connectors are untrusted integrations. They are isolated by:

- explicit capabilities and least-privilege credentials;
- outbound SSRF policy with pinned DNS;
- response size and timeout bounds;
- HMAC/replay protection on ingestion where applicable;
- no redirect following and no arbitrary URL construction from user input;
- audit of every invocation and every configuration change.

## 2. Capability verification

A connector is not `SUPPORTED` because a class exists. It must have:

1. a real adapter with request/response handling;
2. a capability declaration (`read`, `write`, `execute`);
3. a bounded integration test against a local fixture;
4. a documented auth/secret model;
5. a failure mode that fails closed.

Cloud CSPM adapters (AWS/Azure/GCP/OpenStack read-only) are **ROADMAP** in this
wave. Do not claim cloud posture assessment beyond the derived inventory view.

## 3. Broker interaction

Write/execute connector operations are only reachable through the Execution
Broker with policy evaluation, approvals, blast-radius/cooldown checks and
post-verification. A connector cannot self-authorize an operation.

## 4. Secrets

- Secrets are encrypted at rest with the configured key.
- They are never returned by the API or written to audit/logs/prompts.
- Rotation and external Vault/HSM adapters are partially prepared but not
  verified in this wave.
- Production refuses to start with missing mandatory secrets.
