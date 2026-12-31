# ADR 0001: Deterministic Traffic-Light Pipeline

- **Status:** Accepted
- **Date:** 2026-12-31

## Context
Teams adopting LLMs need predictable enforcement of kill switches, secret/PII redaction, prompt-injection checks, and spend limits without relying on a second LLM to decide whether the first LLM is allowed to run.

## Decision
Implement a fixed **6-stage deterministic pipeline** (Kill Switch → Redactor → Scope/Injection Gate → Red/Yellow/Green Classifier → Budget Gate → Outbound Scan + Audit Log) driven by YAML policy packs.

- `red`: Hard block (`403`), upstream never called.
- `yellow`: Redact sensitive values, attach `X-Guardrail-Tier: yellow` and `X-Guardrail-Warning`, and forward sanitized text.
- `green`: Forward normally.

## Consequences
- Sub-millisecond guardrail overhead and zero extra LLM cost per request.
- Deterministic, unit-testable enforcement with clear policy overrides (`default` vs `strict_enterprise`).
- Semantic jailbreaks not matching configured patterns require future layered classifiers.
