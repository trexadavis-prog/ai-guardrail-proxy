"""FastAPI server exposing the drop-in proxy, native API, admin controls, and Inspector UI."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse

from . import __version__
from .models import (
    BudgetLimits,
    BudgetResetRequest,
    BudgetUpdate,
    ChatCompletionRequest,
    GuardEvaluateRequest,
    KillSwitchUpdate,
    PolicySwitchRequest,
)
from .pipeline import GuardrailPipeline
from .policy import PolicyRegistry
from .store import GuardrailStore

_DEFAULT_ROOT = Path(__file__).resolve().parent.parent
_STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    db_path: str | Path | None = None,
    policies_dir: str | Path | None = None,
    admin_api_key: str | None = None,
    default_policy: str | None = None,
) -> FastAPI:
    resolved_db = Path(db_path or os.getenv("GUARDRAIL_DB_PATH", "data/guardrail.sqlite3"))
    resolved_policies = Path(
        policies_dir or os.getenv("GUARDRAIL_POLICIES_DIR", str(_DEFAULT_ROOT / "policies"))
    )
    resolved_default_policy = default_policy or os.getenv("GUARDRAIL_DEFAULT_POLICY", "default")
    resolved_admin_key = (
        admin_api_key if admin_api_key is not None else os.getenv("ADMIN_API_KEY", "")
    )

    registry = PolicyRegistry(resolved_policies)
    store = GuardrailStore(resolved_db, default_policy=resolved_default_policy)
    pipeline = GuardrailPipeline(registry, store)

    app = FastAPI(
        title="AI Guardrail Proxy",
        version=__version__,
        description=(
            "Drop-in OpenAI-compatible AI guardrail proxy with deterministic Traffic-Light "
            "safety gates, PII/secret redaction, per-caller budgets, kill switches, and "
            "SHA-256 hash-chained audit logging."
        ),
    )

    app.state.registry = registry
    app.state.store = store
    app.state.pipeline = pipeline

    def require_admin(x_admin_key: str | None = Header(default=None)) -> None:
        if resolved_admin_key and x_admin_key != resolved_admin_key:
            raise HTTPException(status_code=401, detail="Invalid or missing X-Admin-Key")

    @app.get("/", response_class=HTMLResponse)
    async def inspector_ui() -> HTMLResponse:
        html_path = _STATIC_DIR / "index.html"
        return HTMLResponse(html_path.read_text(encoding="utf-8"))

    @app.get("/health")
    async def health() -> dict[str, Any]:
        policy = pipeline.active_policy()
        kill = store.get_kill_switch_state()
        return {
            "status": "halted" if kill["global"].get("enabled") else "ok",
            "version": __version__,
            "active_policy": policy.name,
            "upstream_default": os.getenv("GUARDRAIL_UPSTREAM", "mock"),
            "admin_auth_enabled": bool(resolved_admin_key),
        }

    @app.get("/v1/models")
    async def list_models() -> dict[str, Any]:
        models = [
            {"id": "mock:guardrail-demo", "object": "model", "owned_by": "local-mock"},
            {"id": "ollama:qwen2.5-coder:3b", "object": "model", "owned_by": "ollama"},
            {"id": "gemini:gemini-2.5-flash", "object": "model", "owned_by": "google"},
            {"id": "openai:gpt-4o-mini", "object": "model", "owned_by": "openai"},
        ]
        return {"object": "list", "data": models}

    @app.post("/v1/chat/completions")
    async def chat_completions(
        req: ChatCompletionRequest,
        x_caller_id: str | None = Header(default=None),
        x_upstream_provider: str | None = Header(default=None),
    ) -> JSONResponse:
        if req.stream:
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "message": (
                            "Streaming (stream=true) is not supported in v1; "
                            "see docs/SPEC.md non-goals."
                        ),
                        "type": "invalid_request_error",
                        "code": "streaming_not_supported",
                    }
                },
            )
        try:
            result = await pipeline.execute_chat(req, x_caller_id, x_upstream_provider)
        except ValueError as exc:
            return JSONResponse(
                status_code=400,
                content={"error": {"message": str(exc), "type": "invalid_request_error"}},
            )
        except RuntimeError as exc:
            return JSONResponse(
                status_code=502,
                content={"error": {"message": str(exc), "type": "upstream_error"}},
            )
        return JSONResponse(
            status_code=result.http_status,
            headers=result.headers,
            content=result.body,
        )

    @app.post("/guard/evaluate")
    async def guard_evaluate(
        req: GuardEvaluateRequest,
        x_caller_id: str | None = Header(default=None),
    ) -> JSONResponse:
        result = pipeline.evaluate(req, x_caller_id)
        return JSONResponse(
            status_code=result.http_status,
            headers={
                "X-Guardrail-Request-ID": result.request_id,
                "X-Guardrail-Tier": result.tier,
                "X-Guardrail-Policy": result.policy,
                "X-Guardrail-Redactions": str(sum(r.count for r in result.redactions)),
            },
            content=result.model_dump(),
        )

    @app.get("/audit/verify")
    async def audit_verify() -> dict[str, Any]:
        return store.verify_audit_chain()

    @app.get("/admin/status", dependencies=[Depends(require_admin)])
    async def admin_status() -> dict[str, Any]:
        policy = pipeline.active_policy()
        limits = store.get_effective_limits(policy, "default")
        usage_map = store.list_caller_usage()
        return {
            "active_policy": policy.name,
            "available_policies": [
                {"name": p.name, "description": p.description, "secret_tier": p.secret_tier}
                for p in registry.all().values()
            ],
            "kill_switch": store.get_kill_switch_state(),
            "limits": {
                "global": limits["global"].model_dump(),
                "caller_default": limits["caller"].model_dump(),
            },
            "usage": {
                "global": usage_map.get("global", {"turns": 0, "tokens": 0, "cost_usd": 0.0}),
                "callers": {
                    k.removeprefix("caller:"): v
                    for k, v in usage_map.items()
                    if k.startswith("caller:")
                },
            },
            "audit": store.verify_audit_chain(),
        }

    @app.get("/admin/events", dependencies=[Depends(require_admin)])
    async def admin_events(limit: int = Query(default=40, ge=1, le=500)) -> dict[str, Any]:
        return {"events": store.list_events(limit=limit)}

    @app.post("/admin/kill-switch", dependencies=[Depends(require_admin)])
    async def admin_kill_switch(update: KillSwitchUpdate) -> dict[str, Any]:
        state = store.set_kill_switch(
            enabled=update.enabled,
            caller_id=update.caller_id,
            reason=update.reason,
        )
        return {"kill_switch": state}

    @app.post("/admin/budgets", dependencies=[Depends(require_admin)])
    async def admin_budgets(update: BudgetUpdate) -> dict[str, Any]:
        limits = BudgetLimits(
            max_turns=update.max_turns,
            max_tokens=update.max_tokens,
            max_cost_usd=update.max_cost_usd,
        )
        store.set_budget_override(update.scope, limits, caller_id=update.caller_id)
        return {"updated": True, "scope": update.scope, "limits": limits.model_dump()}

    @app.post("/admin/budgets/reset", dependencies=[Depends(require_admin)])
    async def admin_budgets_reset(req: BudgetResetRequest) -> dict[str, Any]:
        store.reset_budgets(scope=req.scope, caller_id=req.caller_id)
        return {"reset": True, "scope": req.scope, "caller_id": req.caller_id}

    @app.post("/admin/policy", dependencies=[Depends(require_admin)])
    async def admin_policy(req: PolicySwitchRequest) -> dict[str, Any]:
        try:
            pack = registry.get(req.name)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        store.set_active_policy_name(pack.name)
        return {"active_policy": pack.name, "description": pack.description}

    return app


app = create_app()
