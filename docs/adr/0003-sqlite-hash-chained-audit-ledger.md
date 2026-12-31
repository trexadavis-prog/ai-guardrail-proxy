# ADR 0003: SQLite SHA-256 Hash-Chained Audit Ledger

- **Status:** Accepted
- **Date:** 2026-12-31

## Context
Security and compliance teams need verifiable proof that guardrail decisions, kill-switch toggles, and redactions were logged without silent tampering—while keeping local setup dependency-free.

## Decision
Store runtime state, budget counters, and append-only `audit_events` in SQLite. Each audit row stores `prev_hash` (genesis `"0" * 64` for row 1) and `event_hash = SHA-256(canonical_json({prev_hash, payload}))`. Expose `GET /audit/verify` to recompute and validate the entire chain on demand.

## Consequences
- Zero external infrastructure required (runs anywhere Python + SQLite run).
- Any post-hoc edit or deletion of an audit row is immediately detected by `GET /audit/verify`.
- Single-node storage is intended for demos, internal tools, and Compose deployments; high-throughput clusters would swap `GuardrailStore` behind the same interface for Postgres or an immutable log store.
