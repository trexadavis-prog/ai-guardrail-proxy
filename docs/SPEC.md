# Specification — `ai-guardrail-proxy` (v0.1.0)

## 1. Purpose
`ai-guardrail-proxy` sits between applications/AI agents and upstream LLM providers as a deterministic safety, redaction, budget, and audit enforcement layer.

## 2. Integration Modes
1. **OpenAI-Compatible Drop-In Proxy (`POST /v1/chat/completions`)**
   - Accepts standard OpenAI chat completion payloads (`model`, `messages`, `temperature`, `max_tokens`, `user`, `stream`).
   - Callers identify their tenant/agent with `X-Caller-ID` (falls back to `user`, then `"default"`).
   - Upstream provider is selected via `X-Upstream-Provider`, `<provider>:<model>` prefix, or `GUARDRAIL_UPSTREAM` env var (`mock` default).
2. **Native Sidecar API (`POST /guard/evaluate`)**
   - Evaluates arbitrary text against the active policy pack (`inbound` or `outbound`) without calling an upstream LLM.

## 3. 6-Stage Deterministic Pipeline
Every request runs these stages strictly in order:

| Stage | Name | Condition | Outcome |
| :---: | :--- | :--- | :--- |
| 1 | Kill Switch | Global or caller kill switch enabled | `503 Service Unavailable`, audit logged |
| 2 | Secret & PII Redactor | Private keys, AWS keys, GitHub tokens, `sk-*` keys, JWTs, Luhn-valid credit cards, SSNs, emails, US phone numbers | Replaced with `[REDACTED:<KIND>]` |
| 3 | Scope & Injection Gate | Prompt length > `max_prompt_chars`, forbidden topic substring, or injection regex match | Escalates tier to `red` |
| 4 | Traffic-Light Classifier | Combines Stage 3 result with `policy.secret_tier` and `policy.pii_tier` | `red` → `403`, `yellow` → warn + forward, `green` → forward |
| 5 | Budget Gate | Global or caller turns, tokens, or USD cost cap reached | `429 Too Many Requests`, audit logged |
| 6 | Outbound Scan + Audit Log | Scans upstream reply for secrets/PII & forbidden patterns; records exact usage; appends SHA-256 chained audit row | Always appended for allow, warn, and block events |

## 4. Response Headers
- `X-Guardrail-Request-ID`: Unique identifier (`grd_<hex>`)
- `X-Guardrail-Policy`: Active policy pack name
- `X-Guardrail-Tier`: `green`, `yellow`, or `red`
- `X-Guardrail-Redactions`: Total inbound + outbound redaction count
- `X-Guardrail-Warning`: Present when `tier == "yellow"`

## 5. Admin Authentication
- When `ADMIN_API_KEY` is non-empty, all `/admin/*` endpoints require matching `X-Admin-Key` header (`401` otherwise).
- When unset (local demo mode), `/admin/*` endpoints are open.

## 6. v1 Non-Goals
- **SSE Streaming (`stream: true`):** Intentionally rejected with `400 streaming_not_supported` in v1 so outbound scanning can guarantee complete-message redaction and exact usage accounting.
- **Semantic / LLM-based injection classification:** v1 uses deterministic regex/topic rules for predictable latency and zero extra LLM cost.
- **Distributed multi-node rate limiting:** v1 stores runtime state and the audit ledger in SQLite for single-node / Compose simplicity.
