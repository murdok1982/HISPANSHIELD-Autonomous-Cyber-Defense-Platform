# AI Security — HISPANSHIELD

- **Version:** 1.0 evolution wave
- **Status:** architecture and runtime controls implemented; model evaluation lab
  and hybrid RAG remain roadmap.

## 1. Security principle

Security does not depend on the model obeying a prompt. The model is treated as
an untrusted text generator:

- It cannot authorize actions.
- It cannot alter autonomy levels.
- It cannot call the broker or execute defensive actions.
- Its outputs are parsed as untrusted data and validated against evidence.

## 2. Controls in place

| Control | Implementation | Verification |
| :--- | :--- | :--- |
| Local-first providers | Ollama / vLLM / llama.cpp / OpenAI-compatible local endpoints | existing provider tests |
| External provider gate | HTTPS + EU region + platform/tenant opt-in | `VULN-008/021` tests |
| SSRF / DNS rebinding | pinned-DNS HTTP backend | `test_outbound_pinning.py` |
| Prompt injection | untrusted-data delimiters + instruction neutralisation | `test_prompt_safety.py` |
| Prompt/PII redaction in audit | redacted ledger payloads | existing AI tests |
| No fabricated completion | 503 when no healthy provider; deterministic evidence fallback | `test_agents.py` |
| Durable bounded execution | `agent_executions` budgets, leases, checkpoints, DLQ | `test_agent_runtime.py` |
| Read-only tooling | handler allowlist, no broker path | `handler` registry + review |
| Evidence grounding | claims ↔ evidence ↔ citations; grounded facts only | `test_reasoning.py` |
| Independent review | claim author cannot approve own claim | `test_reasoning.py` |
| Detection lab isolation | backtests are offline; no auto-deploy | `test_detection_lab.py` |

## 3. Agent runtime boundaries

- Maximum autonomy accepted by the runtime: **A1** (read-only investigation).
- Registered handlers: inventory snapshot, threat indicators, open incidents,
  exposed assets, reasoning summary, graph summary, evidence inventory.
- Hard caps: 100 steps, 200 tool calls, 3 600 s, 200 000 tokens per execution.
- Leases expire and are recoverable; completed steps are not duplicated.
- Failure path: retry with bounded backoff, then `dead_letter`; reconciliation
  is an explicit audited action.

## 4. Model registry (honest status)

The existing registry stores model, version, provider, capabilities and routing
metadata. **Not implemented in this wave:** model drift monitoring, automated
evaluation datasets, groundedness/hallucination scoring and task-based safety
re-certification. Sensitive tasks must therefore use models approved by the
operator, not by an automated evaluator.

## 5. RAG

Current retrieval remains local embedding/hash retrieval with citations.
Hybrid BM25 + semantic + RRF + reranker, graph retrieval and temporal retrieval
are **roadmap**. Retrieved documents are always treated as untrusted data.

## 6. Residual risks

1. A model can still produce a plausible but wrong narrative; grounding reduces
   this but does not eliminate it. Human review is mandatory for facts.
2. Caller-supplied evidence hashes are not proof unless the collector is trusted.
3. Account sharing breaks separation of duties for claim/DPIA/rule approval.
4. No global per-tenant agent concurrency quota yet.
