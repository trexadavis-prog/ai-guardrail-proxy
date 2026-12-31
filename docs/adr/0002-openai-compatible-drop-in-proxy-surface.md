# ADR 0002: OpenAI-Compatible Drop-In Proxy Surface

- **Status:** Accepted
- **Date:** 2026-12-31

## Context
Rewriting every internal app and agent to call a custom guardrail SDK slows adoption and invites bypasses.

## Decision
Expose a dual-mode HTTP surface:
1. OpenAI-compatible `POST /v1/chat/completions` (plus `GET /v1/models`) so existing SDKs only need to change `base_url`.
2. Native `POST /guard/evaluate` for workflows or sidecars that only need a policy verdict and sanitized text.

Defer SSE streaming (`stream: true`) in v1 (`400 streaming_not_supported`) so outbound scanning always operates on complete responses and exact token usage.

## Consequences
- Zero-code-change migration for OpenAI SDK callers (just set `base_url`).
- Clean adapter seam supporting `mock`, `ollama`, `gemini`, and `openai` upstreams.
- Streaming callers must use non-streaming mode until buffered SSE scanning is added.
