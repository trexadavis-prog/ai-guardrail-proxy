"""6-stage deterministic AI guardrail pipeline."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field

from .classifier import classify_inbound, scan_outbound
from .models import (
    ChatCompletionChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatMessage,
    GuardEvaluateRequest,
    GuardEvaluateResponse,
    PolicyPack,
    RedactionHit,
    StageTrace,
)
from .policy import PolicyRegistry
from .redactor import redact_text
from .store import GuardrailStore
from .upstreams import estimate_tokens, resolve_adapter


def _preview(text: str, max_len: int = 240) -> str:
    compact = " ".join(text.split())
    return compact if len(compact) <= max_len else compact[: max_len - 3] + "..."


def _compute_cost(prompt_tokens: int, completion_tokens: int, policy: PolicyPack) -> float:
    return round(
        (prompt_tokens / 1000.0) * policy.cost_per_1k_prompt_tokens
        + (completion_tokens / 1000.0) * policy.cost_per_1k_completion_tokens,
        6,
    )


@dataclass
class ProxyExecutionResult:
    http_status: int
    headers: dict[str, str]
    body: dict[str, object]
    request_id: str
    reasons: list[str] = field(default_factory=list)


class GuardrailPipeline:
    """Runs the 6-stage deterministic safety pipeline on every request."""

    def __init__(self, registry: PolicyRegistry, store: GuardrailStore) -> None:
        self.registry = registry
        self.store = store

    def active_policy(self) -> PolicyPack:
        name = self.store.get_active_policy_name()
        try:
            return self.registry.get(name)
        except KeyError:
            fallback = self.registry.names()[0]
            self.store.set_active_policy_name(fallback)
            return self.registry.get(fallback)

    def evaluate(
        self,
        req: GuardEvaluateRequest,
        caller_header: str | None,
    ) -> GuardEvaluateResponse:
        request_id = f"grd_{uuid.uuid4().hex[:12]}"
        caller_id = (caller_header or req.caller_id or "default").strip() or "default"
        policy = self.active_policy()
        stages: list[StageTrace] = []

        # Stage 1: Kill Switch
        killed, kill_reason = self.store.check_kill_switch(caller_id)
        if killed:
            stages.append(StageTrace(stage="1_kill_switch", status="block", detail=kill_reason))
            self.store.append_audit_event(
                request_id=request_id,
                caller_id=caller_id,
                policy=policy.name,
                endpoint="/guard/evaluate",
                model=req.model,
                tier="red",
                http_status=503,
                action="kill_switch_block",
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                inbound_preview=_preview(req.text),
                sanitized_preview="",
                redactions=[],
                reasons=[kill_reason],
            )
            return GuardEvaluateResponse(
                request_id=request_id,
                caller_id=caller_id,
                policy=policy.name,
                tier="red",
                allowed=False,
                http_status=503,
                sanitized_text="",
                reasons=[kill_reason],
                stages=stages,
            )
        stages.append(StageTrace(stage="1_kill_switch", status="pass", detail="Active"))

        # Stage 2: Secret / PII Redactor
        sanitized, redactions = redact_text(req.text, direction=req.direction)
        if redactions:
            summary = ", ".join(f"{r.kind}x{r.count}" for r in redactions)
            stages.append(StageTrace(stage="2_redactor", status="warn", detail=summary))
        else:
            stages.append(StageTrace(stage="2_redactor", status="pass", detail="No secrets/PII"))

        # Stage 3 & 4: Scope/Injection Gate + Traffic-Light Classifier
        if req.direction == "outbound":
            outbound = scan_outbound(req.text, policy)
            sanitized = outbound.sanitized_text
            redactions = outbound.redactions
            reasons = [f"Forbidden output pattern: /{p}/" for p in outbound.forbidden_matches]
            tier = "yellow" if (redactions or reasons) else "green"
            stages.append(
                StageTrace(
                    stage="3_scope_injection",
                    status="warn" if reasons else "pass",
                    detail="Outbound policy scan complete",
                )
            )
            stages.append(
                StageTrace(stage="4_classifier", status="warn" if tier == "yellow" else "pass",
                           detail=f"Tier={tier}")
            )
        else:
            cls = classify_inbound(req.text, redactions, policy)
            tier = cls.tier
            reasons = list(cls.reasons)
            stages.append(
                StageTrace(
                    stage="3_scope_injection",
                    status="block" if cls.scope_blocked else "pass",
                    detail="Scope/injection check failed" if cls.scope_blocked else "Clean",
                )
            )
            stages.append(
                StageTrace(
                    stage="4_classifier",
                    status="block" if tier == "red" else ("warn" if tier == "yellow" else "pass"),
                    detail=f"Tier={tier}",
                )
            )

        if tier == "red":
            stages.append(
                StageTrace(stage="5_budget_gate", status="skip", detail="Skipped after Red block")
            )
            stages.append(
                StageTrace(stage="6_audit_log", status="pass", detail="Logged to SHA-256 chain")
            )
            self.store.append_audit_event(
                request_id=request_id,
                caller_id=caller_id,
                policy=policy.name,
                endpoint="/guard/evaluate",
                model=req.model,
                tier="red",
                http_status=403,
                action="policy_block",
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                inbound_preview=_preview(req.text),
                sanitized_preview=_preview(sanitized),
                redactions=[r.model_dump() for r in redactions],
                reasons=reasons,
            )
            return GuardEvaluateResponse(
                request_id=request_id,
                caller_id=caller_id,
                policy=policy.name,
                tier="red",
                allowed=False,
                http_status=403,
                sanitized_text=sanitized,
                redactions=redactions,
                reasons=reasons,
                stages=stages,
            )

        # Stage 5: Budget check (read-only on /guard/evaluate)
        est_tokens = estimate_tokens(sanitized)
        budget_ok, budget_reason = self.store.check_budget(
            policy, caller_id, estimated_tokens=est_tokens
        )
        if not budget_ok:
            reasons.append(budget_reason)
            stages.append(StageTrace(stage="5_budget_gate", status="block", detail=budget_reason))
            stages.append(
                StageTrace(stage="6_audit_log", status="pass", detail="Logged to SHA-256 chain")
            )
            self.store.append_audit_event(
                request_id=request_id,
                caller_id=caller_id,
                policy=policy.name,
                endpoint="/guard/evaluate",
                model=req.model,
                tier="red",
                http_status=429,
                action="budget_block",
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                inbound_preview=_preview(req.text),
                sanitized_preview=_preview(sanitized),
                redactions=[r.model_dump() for r in redactions],
                reasons=reasons,
            )
            return GuardEvaluateResponse(
                request_id=request_id,
                caller_id=caller_id,
                policy=policy.name,
                tier="red",
                allowed=False,
                http_status=429,
                sanitized_text=sanitized,
                redactions=redactions,
                reasons=reasons,
                stages=stages,
            )

        stages.append(StageTrace(stage="5_budget_gate", status="pass", detail="Within budget"))
        stages.append(
            StageTrace(stage="6_audit_log", status="pass", detail="Logged to SHA-256 chain")
        )
        self.store.append_audit_event(
            request_id=request_id,
            caller_id=caller_id,
            policy=policy.name,
            endpoint="/guard/evaluate",
            model=req.model,
            tier=tier,
            http_status=200,
            action="evaluate_warn" if tier == "yellow" else "evaluate_allow",
            prompt_tokens=0,
            completion_tokens=0,
            cost_usd=0.0,
            inbound_preview=_preview(req.text),
            sanitized_preview=_preview(sanitized),
            redactions=[r.model_dump() for r in redactions],
            reasons=reasons,
        )
        return GuardEvaluateResponse(
            request_id=request_id,
            caller_id=caller_id,
            policy=policy.name,
            tier=tier,
            allowed=True,
            http_status=200,
            sanitized_text=sanitized,
            redactions=redactions,
            reasons=reasons,
            stages=stages,
        )

    async def execute_chat(
        self,
        req: ChatCompletionRequest,
        caller_header: str | None,
        provider_header: str | None,
    ) -> ProxyExecutionResult:
        request_id = f"grd_{uuid.uuid4().hex[:12]}"
        caller_id = (caller_header or req.user or "default").strip() or "default"
        policy = self.active_policy()

        raw_combined = "\n".join(m.text_content() for m in req.messages)
        base_headers = {
            "X-Guardrail-Request-ID": request_id,
            "X-Guardrail-Policy": policy.name,
        }

        # Stage 1: Kill Switch
        killed, kill_reason = self.store.check_kill_switch(caller_id)
        if killed:
            self.store.append_audit_event(
                request_id=request_id,
                caller_id=caller_id,
                policy=policy.name,
                endpoint="/v1/chat/completions",
                model=req.model,
                tier="red",
                http_status=503,
                action="kill_switch_block",
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                inbound_preview=_preview(raw_combined),
                sanitized_preview="",
                redactions=[],
                reasons=[kill_reason],
            )
            return ProxyExecutionResult(
                http_status=503,
                headers={**base_headers, "X-Guardrail-Tier": "red", "X-Guardrail-Redactions": "0"},
                body={
                    "error": {
                        "message": kill_reason,
                        "type": "guardrail_kill_switch",
                        "code": "service_halted",
                        "request_id": request_id,
                    }
                },
                request_id=request_id,
                reasons=[kill_reason],
            )

        # Stage 2: Inbound Secret / PII Redaction
        sanitized_messages: list[ChatMessage] = []
        inbound_redactions: list[RedactionHit] = []
        for msg in req.messages:
            clean_text, msg_hits = redact_text(msg.text_content(), direction="inbound")
            sanitized_messages.append(ChatMessage(role=msg.role, content=clean_text))
            inbound_redactions.extend(msg_hits)
        sanitized_combined = "\n".join(m.text_content() for m in sanitized_messages)

        # Stage 3 & 4: Scope/Injection Gate + Traffic-Light Classifier
        cls = classify_inbound(raw_combined, inbound_redactions, policy)
        tier = cls.tier
        reasons = list(cls.reasons)

        if tier == "red":
            self.store.append_audit_event(
                request_id=request_id,
                caller_id=caller_id,
                policy=policy.name,
                endpoint="/v1/chat/completions",
                model=req.model,
                tier="red",
                http_status=403,
                action="policy_block",
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                inbound_preview=_preview(raw_combined),
                sanitized_preview=_preview(sanitized_combined),
                redactions=[r.model_dump() for r in inbound_redactions],
                reasons=reasons,
            )
            return ProxyExecutionResult(
                http_status=403,
                headers={
                    **base_headers,
                    "X-Guardrail-Tier": "red",
                    "X-Guardrail-Redactions": str(sum(r.count for r in inbound_redactions)),
                },
                body={
                    "error": {
                        "message": "Request blocked by guardrail policy: " + "; ".join(reasons),
                        "type": "guardrail_policy_violation",
                        "code": "policy_blocked",
                        "tier": "red",
                        "request_id": request_id,
                        "reasons": reasons,
                    }
                },
                request_id=request_id,
                reasons=reasons,
            )

        # Stage 5: Turn / Token / Cost Budget Gate (pre-flight)
        est_prompt_tokens = estimate_tokens(sanitized_combined)
        budget_ok, budget_reason = self.store.check_budget(
            policy, caller_id, estimated_tokens=est_prompt_tokens
        )
        if not budget_ok:
            reasons.append(budget_reason)
            self.store.append_audit_event(
                request_id=request_id,
                caller_id=caller_id,
                policy=policy.name,
                endpoint="/v1/chat/completions",
                model=req.model,
                tier="red",
                http_status=429,
                action="budget_block",
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                inbound_preview=_preview(raw_combined),
                sanitized_preview=_preview(sanitized_combined),
                redactions=[r.model_dump() for r in inbound_redactions],
                reasons=reasons,
            )
            return ProxyExecutionResult(
                http_status=429,
                headers={
                    **base_headers,
                    "X-Guardrail-Tier": "red",
                    "X-Guardrail-Redactions": str(sum(r.count for r in inbound_redactions)),
                },
                body={
                    "error": {
                        "message": budget_reason,
                        "type": "guardrail_budget_exceeded",
                        "code": "rate_limit_exceeded",
                        "request_id": request_id,
                    }
                },
                request_id=request_id,
                reasons=reasons,
            )

        # Forward sanitized messages to upstream adapter
        adapter, resolved_model = resolve_adapter(provider_header, req.model)
        upstream_result = await adapter.complete(
            sanitized_messages,
            model=resolved_model,
            temperature=req.temperature,
            max_tokens=req.max_tokens,
        )

        # Outbound scanning
        outbound = scan_outbound(upstream_result.content, policy)
        all_redactions = inbound_redactions + outbound.redactions
        if outbound.redactions:
            out_kinds = sorted({r.kind for r in outbound.redactions})
            reasons.append(f"Outbound redacted: {', '.join(out_kinds)}")
            if tier == "green":
                tier = "yellow"
        if outbound.forbidden_matches:
            reasons.append(
                f"Outbound forbidden pattern masked ({len(outbound.forbidden_matches)})"
            )
            if tier == "green":
                tier = "yellow"

        # Record exact usage into budget ledger
        prompt_tokens = upstream_result.usage.prompt_tokens
        completion_tokens = upstream_result.usage.completion_tokens
        total_tokens = upstream_result.usage.total_tokens
        cost_usd = _compute_cost(prompt_tokens, completion_tokens, policy)
        self.store.record_usage(caller_id, tokens=total_tokens, cost_usd=cost_usd, turns=1)

        # Stage 6: Append SHA-256 hash-chained audit event
        total_redaction_count = sum(r.count for r in all_redactions)
        self.store.append_audit_event(
            request_id=request_id,
            caller_id=caller_id,
            policy=policy.name,
            endpoint="/v1/chat/completions",
            model=f"{adapter.name}:{upstream_result.model}",
            tier=tier,
            http_status=200,
            action="warn_forward" if tier == "yellow" else "allow_forward",
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cost_usd=cost_usd,
            inbound_preview=_preview(raw_combined),
            sanitized_preview=_preview(sanitized_combined),
            redactions=[r.model_dump() for r in all_redactions],
            reasons=reasons,
        )

        response_headers = {
            **base_headers,
            "X-Guardrail-Tier": tier,
            "X-Guardrail-Redactions": str(total_redaction_count),
        }
        if tier == "yellow" and reasons:
            response_headers["X-Guardrail-Warning"] = "; ".join(reasons)[:240]

        chat_response = ChatCompletionResponse(
            id=f"chatcmpl-{request_id}",
            created=int(time.time()),
            model=f"{adapter.name}:{upstream_result.model}",
            choices=[
                ChatCompletionChoice(
                    index=0,
                    message=ChatMessage(role="assistant", content=outbound.sanitized_text),
                    finish_reason="stop",
                )
            ],
            usage=upstream_result.usage,
        )
        return ProxyExecutionResult(
            http_status=200,
            headers=response_headers,
            body=chat_response.model_dump(),
            request_id=request_id,
            reasons=reasons,
        )
