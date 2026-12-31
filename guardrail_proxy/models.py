"""Pydantic v2 models for OpenAI proxy traffic, guardrails, policies, and admin APIs."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Tier = Literal["green", "yellow", "red"]
Category = Literal["secret", "pii"]


class ChatMessage(BaseModel):
    role: str
    content: str | list[dict[str, Any]] = ""

    def text_content(self) -> str:
        if isinstance(self.content, str):
            return self.content
        parts: list[str] = []
        for item in self.content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
        return "\n".join(parts)


class ChatCompletionRequest(BaseModel):
    model: str = "mock:guardrail-demo"
    messages: list[ChatMessage]
    temperature: float | None = 0.2
    max_tokens: int | None = None
    stream: bool = False
    user: str | None = None


class ChatCompletionChoice(BaseModel):
    index: int = 0
    message: ChatMessage
    finish_reason: str = "stop"


class UsageInfo(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


class ChatCompletionResponse(BaseModel):
    id: str
    object: str = "chat.completion"
    created: int
    model: str
    choices: list[ChatCompletionChoice]
    usage: UsageInfo


class RedactionHit(BaseModel):
    kind: str
    category: Category
    count: int
    direction: Literal["inbound", "outbound"] = "inbound"


class StageTrace(BaseModel):
    stage: str
    status: Literal["pass", "warn", "block", "skip"]
    detail: str


class GuardEvaluateRequest(BaseModel):
    text: str
    caller_id: str | None = None
    direction: Literal["inbound", "outbound"] = "inbound"
    model: str = "policy-check"


class GuardEvaluateResponse(BaseModel):
    request_id: str
    caller_id: str
    policy: str
    tier: Tier
    allowed: bool
    http_status: int
    sanitized_text: str
    redactions: list[RedactionHit] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    stages: list[StageTrace] = Field(default_factory=list)


class BudgetLimits(BaseModel):
    max_turns: int = Field(gt=0)
    max_tokens: int = Field(gt=0)
    max_cost_usd: float = Field(gt=0)


class PolicyPack(BaseModel):
    name: str
    description: str = ""
    max_prompt_chars: int = Field(default=12000, gt=0)
    secret_tier: Literal["yellow", "red"] = "yellow"
    pii_tier: Literal["yellow", "red"] = "yellow"
    forbidden_topics: list[str] = Field(default_factory=list)
    injection_patterns: list[str] = Field(default_factory=list)
    outbound_forbidden_patterns: list[str] = Field(default_factory=list)
    global_budget: BudgetLimits
    caller_budget: BudgetLimits
    cost_per_1k_prompt_tokens: float = Field(default=0.0025, ge=0)
    cost_per_1k_completion_tokens: float = Field(default=0.01, ge=0)


class KillSwitchUpdate(BaseModel):
    enabled: bool
    caller_id: str | None = None
    reason: str = ""


class BudgetUpdate(BaseModel):
    scope: Literal["global", "caller"] = "caller"
    caller_id: str | None = None
    max_turns: int = Field(gt=0)
    max_tokens: int = Field(gt=0)
    max_cost_usd: float = Field(gt=0)


class BudgetResetRequest(BaseModel):
    scope: Literal["all", "global", "caller"] = "all"
    caller_id: str | None = None


class PolicySwitchRequest(BaseModel):
    name: str
