"""SQLite runtime state store and SHA-256 hash-chained audit ledger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .models import BudgetLimits, PolicyPack

GENESIS_HASH = "0" * 64


def _canonical_event_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        {"prev_hash": prev_hash, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class GuardrailStore:
    """Thread-safe SQLite store for kill switches, budgets, policies, and audit logs."""

    def __init__(self, db_path: str | Path, default_policy: str = "default") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema(default_policy)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self, default_policy: str) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runtime_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS budget_usage (
                    scope_key TEXT PRIMARY KEY,
                    turns INTEGER NOT NULL DEFAULT 0,
                    tokens INTEGER NOT NULL DEFAULT 0,
                    cost_usd REAL NOT NULL DEFAULT 0.0
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    caller_id TEXT NOT NULL,
                    policy TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    model TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    http_status INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    prompt_tokens INTEGER NOT NULL,
                    completion_tokens INTEGER NOT NULL,
                    cost_usd REAL NOT NULL,
                    inbound_preview TEXT NOT NULL,
                    sanitized_preview TEXT NOT NULL,
                    redactions_json TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );
                """
            )
            conn.execute(
                "INSERT OR IGNORE INTO runtime_state (key, value) VALUES (?, ?)",
                ("active_policy", json.dumps(default_policy)),
            )
            conn.execute(
                "INSERT OR IGNORE INTO runtime_state (key, value) VALUES (?, ?)",
                ("kill_switch_global", json.dumps({"enabled": False, "reason": ""})),
            )
            conn.execute(
                "INSERT OR IGNORE INTO runtime_state (key, value) VALUES (?, ?)",
                ("kill_switch_callers", json.dumps({})),
            )
            conn.execute(
                "INSERT OR IGNORE INTO runtime_state (key, value) VALUES (?, ?)",
                ("budget_overrides", json.dumps({})),
            )

    def _get_json(self, conn: sqlite3.Connection, key: str, default: Any) -> Any:
        row = conn.execute("SELECT value FROM runtime_state WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        return json.loads(row["value"])

    def _set_json(self, conn: sqlite3.Connection, key: str, value: Any) -> None:
        conn.execute(
            "INSERT INTO runtime_state (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, json.dumps(value)),
        )

    def get_active_policy_name(self) -> str:
        with self._lock, self._connect() as conn:
            return str(self._get_json(conn, "active_policy", "default"))

    def set_active_policy_name(self, name: str) -> None:
        with self._lock, self._connect() as conn:
            self._set_json(conn, "active_policy", name)

    def get_kill_switch_state(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            return {
                "global": self._get_json(
                    conn, "kill_switch_global", {"enabled": False, "reason": ""}
                ),
                "callers": self._get_json(conn, "kill_switch_callers", {}),
            }

    def check_kill_switch(self, caller_id: str) -> tuple[bool, str]:
        state = self.get_kill_switch_state()
        global_sw = state["global"]
        if global_sw.get("enabled"):
            reason = global_sw.get("reason") or "Global kill switch is active"
            return True, reason
        caller_sw = state["callers"].get(caller_id)
        if caller_sw and caller_sw.get("enabled"):
            reason = caller_sw.get("reason") or f"Kill switch active for caller '{caller_id}'"
            return True, reason
        return False, ""

    def set_kill_switch(
        self,
        enabled: bool,
        caller_id: str | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            if caller_id:
                callers = self._get_json(conn, "kill_switch_callers", {})
                if enabled:
                    callers[caller_id] = {"enabled": True, "reason": reason}
                else:
                    callers.pop(caller_id, None)
                self._set_json(conn, "kill_switch_callers", callers)
            else:
                self._set_json(conn, "kill_switch_global", {"enabled": enabled, "reason": reason})
            return {
                "global": self._get_json(conn, "kill_switch_global", {}),
                "callers": self._get_json(conn, "kill_switch_callers", {}),
            }

    def get_effective_limits(self, policy: PolicyPack, caller_id: str) -> dict[str, BudgetLimits]:
        with self._lock, self._connect() as conn:
            overrides = self._get_json(conn, "budget_overrides", {})
        global_raw = overrides.get("global")
        caller_raw = overrides.get(f"caller:{caller_id}") or overrides.get("caller:*")
        return {
            "global": BudgetLimits.model_validate(global_raw)
            if global_raw
            else policy.global_budget,
            "caller": BudgetLimits.model_validate(caller_raw)
            if caller_raw
            else policy.caller_budget,
        }

    def set_budget_override(
        self,
        scope: str,
        limits: BudgetLimits,
        caller_id: str | None = None,
    ) -> None:
        key = "global" if scope == "global" else f"caller:{caller_id or '*'}"
        with self._lock, self._connect() as conn:
            overrides = self._get_json(conn, "budget_overrides", {})
            overrides[key] = limits.model_dump()
            self._set_json(conn, "budget_overrides", overrides)

    def get_usage(self, scope_key: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT turns, tokens, cost_usd FROM budget_usage WHERE scope_key = ?",
                (scope_key,),
            ).fetchone()
        if not row:
            return {"turns": 0, "tokens": 0, "cost_usd": 0.0}
        return {
            "turns": int(row["turns"]),
            "tokens": int(row["tokens"]),
            "cost_usd": round(float(row["cost_usd"]), 6),
        }

    def list_caller_usage(self) -> dict[str, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT scope_key, turns, tokens, cost_usd FROM budget_usage"
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            out[str(row["scope_key"])] = {
                "turns": int(row["turns"]),
                "tokens": int(row["tokens"]),
                "cost_usd": round(float(row["cost_usd"]), 6),
            }
        return out

    def check_budget(
        self,
        policy: PolicyPack,
        caller_id: str,
        estimated_tokens: int = 0,
    ) -> tuple[bool, str]:
        limits = self.get_effective_limits(policy, caller_id)
        for scope_name, scope_key, lim in (
            ("global", "global", limits["global"]),
            (f"caller '{caller_id}'", f"caller:{caller_id}", limits["caller"]),
        ):
            usage = self.get_usage(scope_key)
            if usage["turns"] >= lim.max_turns:
                return False, f"Turn budget exceeded for {scope_name} ({lim.max_turns} max)"
            if usage["tokens"] + estimated_tokens > lim.max_tokens:
                return False, f"Token budget exceeded for {scope_name} ({lim.max_tokens} max)"
            if usage["cost_usd"] >= lim.max_cost_usd:
                return False, f"Cost budget exceeded for {scope_name} (${lim.max_cost_usd:.2f} max)"
        return True, ""

    def record_usage(
        self,
        caller_id: str,
        tokens: int,
        cost_usd: float,
        turns: int = 1,
    ) -> None:
        with self._lock, self._connect() as conn:
            for scope_key in ("global", f"caller:{caller_id}"):
                conn.execute(
                    """
                    INSERT INTO budget_usage (scope_key, turns, tokens, cost_usd)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(scope_key) DO UPDATE SET
                        turns = turns + excluded.turns,
                        tokens = tokens + excluded.tokens,
                        cost_usd = cost_usd + excluded.cost_usd
                    """,
                    (scope_key, turns, tokens, cost_usd),
                )

    def reset_budgets(self, scope: str = "all", caller_id: str | None = None) -> None:
        with self._lock, self._connect() as conn:
            if scope == "all":
                conn.execute("DELETE FROM budget_usage")
            elif scope == "global":
                conn.execute("DELETE FROM budget_usage WHERE scope_key = 'global'")
            elif scope == "caller" and caller_id:
                conn.execute(
                    "DELETE FROM budget_usage WHERE scope_key = ?",
                    (f"caller:{caller_id}",),
                )

    def append_audit_event(
        self,
        *,
        request_id: str,
        caller_id: str,
        policy: str,
        endpoint: str,
        model: str,
        tier: str,
        http_status: int,
        action: str,
        prompt_tokens: int,
        completion_tokens: int,
        cost_usd: float,
        inbound_preview: str,
        sanitized_preview: str,
        redactions: list[dict[str, Any]],
        reasons: list[str],
    ) -> str:
        timestamp = round(time.time(), 4)
        redactions_json = json.dumps(redactions, sort_keys=True)
        reasons_json = json.dumps(reasons)
        cost_rounded = round(cost_usd, 6)

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(row["event_hash"]) if row else GENESIS_HASH
            payload = {
                "request_id": request_id,
                "timestamp": timestamp,
                "caller_id": caller_id,
                "policy": policy,
                "endpoint": endpoint,
                "model": model,
                "tier": tier,
                "http_status": http_status,
                "action": action,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "cost_usd": cost_rounded,
                "inbound_preview": inbound_preview,
                "sanitized_preview": sanitized_preview,
                "redactions_json": redactions_json,
                "reasons_json": reasons_json,
            }
            event_hash = _canonical_event_hash(prev_hash, payload)
            conn.execute(
                """
                INSERT INTO audit_events (
                    request_id, timestamp, caller_id, policy, endpoint, model,
                    tier, http_status, action, prompt_tokens, completion_tokens,
                    cost_usd, inbound_preview, sanitized_preview,
                    redactions_json, reasons_json, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    timestamp,
                    caller_id,
                    policy,
                    endpoint,
                    model,
                    tier,
                    http_status,
                    action,
                    prompt_tokens,
                    completion_tokens,
                    cost_rounded,
                    inbound_preview,
                    sanitized_preview,
                    redactions_json,
                    reasons_json,
                    prev_hash,
                    event_hash,
                ),
            )
        return event_hash

    def list_events(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        events: list[dict[str, Any]] = []
        for row in rows:
            events.append(
                {
                    "seq": row["seq"],
                    "request_id": row["request_id"],
                    "timestamp": row["timestamp"],
                    "caller_id": row["caller_id"],
                    "policy": row["policy"],
                    "endpoint": row["endpoint"],
                    "model": row["model"],
                    "tier": row["tier"],
                    "http_status": row["http_status"],
                    "action": row["action"],
                    "prompt_tokens": row["prompt_tokens"],
                    "completion_tokens": row["completion_tokens"],
                    "cost_usd": row["cost_usd"],
                    "inbound_preview": row["inbound_preview"],
                    "sanitized_preview": row["sanitized_preview"],
                    "redactions": json.loads(row["redactions_json"]),
                    "reasons": json.loads(row["reasons_json"]),
                    "prev_hash": row["prev_hash"],
                    "event_hash": row["event_hash"],
                }
            )
        return events

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()

        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "checked_events": int(row["seq"]) - 1,
                    "broken_at_seq": int(row["seq"]),
                    "reason": "prev_hash link mismatch",
                }
            payload = {
                "request_id": row["request_id"],
                "timestamp": row["timestamp"],
                "caller_id": row["caller_id"],
                "policy": row["policy"],
                "endpoint": row["endpoint"],
                "model": row["model"],
                "tier": row["tier"],
                "http_status": row["http_status"],
                "action": row["action"],
                "prompt_tokens": row["prompt_tokens"],
                "completion_tokens": row["completion_tokens"],
                "cost_usd": row["cost_usd"],
                "inbound_preview": row["inbound_preview"],
                "sanitized_preview": row["sanitized_preview"],
                "redactions_json": row["redactions_json"],
                "reasons_json": row["reasons_json"],
            }
            computed = _canonical_event_hash(str(row["prev_hash"]), payload)
            if row["event_hash"] != computed:
                return {
                    "valid": False,
                    "checked_events": int(row["seq"]) - 1,
                    "broken_at_seq": int(row["seq"]),
                    "reason": "event_hash content mismatch (tampering detected)",
                }
            expected_prev = str(row["event_hash"])

        return {
            "valid": True,
            "checked_events": len(rows),
            "head_hash": expected_prev,
        }
