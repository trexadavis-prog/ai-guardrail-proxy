# Architecture — `ai-guardrail-proxy`

## Module Boundaries

| Module | Responsibility |
| :--- | :--- |
| `guardrail_proxy/models.py` | Typed Pydantic v2 contracts for OpenAI requests/responses, policy packs, evaluations, and admin payloads. |
| `guardrail_proxy/policy.py` | Loads and validates YAML policy packs from `policies/` into `PolicyRegistry`. |
| `guardrail_proxy/redactor.py` | Pure, deterministic regex + Luhn credit-card redactor returning `(sanitized_text, hits)`. |
| `guardrail_proxy/classifier.py` | Pure inbound scope/injection/tier classification and outbound forbidden-pattern scanning. |
| `guardrail_proxy/store.py` | Thread-safe SQLite store for runtime state (active policy, kill switches, budget overrides), usage counters, and SHA-256 hash-chained `audit_events`. |
| `guardrail_proxy/upstreams.py` | `UpstreamAdapter` protocol with `mock`, `ollama`, `gemini`, and `openai` implementations plus header/prefix/env resolver. |
| `guardrail_proxy/pipeline.py` | Orchestrates the 6-stage deterministic pipeline for both `/v1/chat/completions` and `/guard/evaluate`. |
| `guardrail_proxy/server.py` | FastAPI HTTP layer, optional `X-Admin-Key` guard, header propagation, and static Inspector UI route. |
| `guardrail_proxy/cli.py` | `guardrail-proxy serve` CLI wrapper around `uvicorn`. |

## Request Sequence

```mermaid
sequenceDiagram
    participant C as Caller
    participant S as FastAPI Server
    participant P as GuardrailPipeline
    participant DB as SQLite Store
    participant U as Upstream Adapter

    C->>S: POST /v1/chat/completions (X-Caller-ID)
    S->>P: execute_chat(req, caller, provider)
    P->>DB: check_kill_switch(caller)
    alt Killed
        P->>DB: append_audit_event(503)
        P-->>C: 503 Service Unavailable
    else Active
        P->>P: redact_text (inbound) + classify_inbound
        alt Tier == red
            P->>DB: append_audit_event(403)
            P-->>C: 403 Forbidden
        else Green or Yellow
            P->>DB: check_budget(global + caller)
            alt Over budget
                P->>DB: append_audit_event(429)
                P-->>C: 429 Too Many Requests
            else Within budget
                P->>U: complete(sanitized_messages)
                U-->>P: reply + usage
                P->>P: scan_outbound(reply)
                P->>DB: record_usage(tokens, cost)
                P->>DB: append_audit_event(200)
                P-->>C: 200 OK + X-Guardrail-* headers
            end
        end
    end
```

## Key Invariants
1. **No raw secrets reach upstream models:** Inbound redaction always executes before `adapter.complete(...)`.
2. **Every terminal outcome is audited:** Kill-switch halts (`503`), policy blocks (`403`), budget blocks (`429`), and successful forwards (`200`) all append a chained SHA-256 row.
3. **Tamper evidence:** Modifying any column of any historical row in `audit_events` breaks `event_hash` or the next row's `prev_hash`, causing `GET /audit/verify` to return `valid: false`.
4. **Offline determinism:** With `GUARDRAIL_UPSTREAM=mock` (default), all demos, tests, and CI checks run with zero network calls and zero API keys.
