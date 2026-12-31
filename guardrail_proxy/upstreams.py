"""Pluggable upstream LLM adapters (mock, ollama, gemini, openai-compatible)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Protocol

import httpx

from .models import ChatMessage, UsageInfo


@dataclass
class UpstreamResult:
    content: str
    model: str
    usage: UsageInfo


class UpstreamAdapter(Protocol):
    name: str

    async def complete(
        self,
        messages: list[ChatMessage],
        model: str,
        temperature: float | None = 0.2,
        max_tokens: int | None = None,
    ) -> UpstreamResult: ...


def estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


class MockUpstreamAdapter:
    """Offline deterministic adapter for zero-key demos, tests, and CI."""

    name = "mock"

    async def complete(
        self,
        messages: list[ChatMessage],
        model: str,
        temperature: float | None = 0.2,
        max_tokens: int | None = None,
    ) -> UpstreamResult:
        joined = "\n".join(m.text_content() for m in messages)
        last_user = next(
            (m.text_content() for m in reversed(messages) if m.role == "user"),
            joined,
        )

        if "[SIMULATE_LEAK]" in last_user:
            reply = (
                "Diagnostics export complete. Contact admin@acme-internal.example "
                "with token sk-fakeleak0123456789abcdef0123456789 for access."
            )
        elif "[REDACTED:" in last_user:
            reply = (
                "Received your sanitized prompt safely. All sensitive tokens were "
                "masked before reaching the model: "
                f"{last_user[:160]}"
            )
        else:
            reply = f"[mock:{model}] Safe response to: {last_user[:200]}"

        prompt_tokens = estimate_tokens(joined)
        completion_tokens = estimate_tokens(reply)
        return UpstreamResult(
            content=reply,
            model=model,
            usage=UsageInfo(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=prompt_tokens + completion_tokens,
            ),
        )


class OllamaUpstreamAdapter:
    """Local Ollama chat adapter."""

    name = "ollama"

    def __init__(self, base_url: str | None = None) -> None:
        self.base_url = (
            base_url or os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
        ).rstrip("/")

    async def complete(
        self,
        messages: list[ChatMessage],
        model: str,
        temperature: float | None = 0.2,
        max_tokens: int | None = None,
    ) -> UpstreamResult:
        payload = {
            "model": model,
            "messages": [{"role": m.role, "content": m.text_content()} for m in messages],
            "stream": False,
            "options": {"temperature": temperature if temperature is not None else 0.2},
        }
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(f"{self.base_url}/api/chat", json=payload)
            resp.raise_for_status()
            data = resp.json()
        content = str(data.get("message", {}).get("content", ""))
        prompt_tokens = int(data.get("prompt_eval_count") or estimate_tokens(str(payload)))
        completion_tokens = int(data.get("eval_count") or estimate_tokens(content))
        return UpstreamResult(
            content=content,
            model=model,
            usage=UsageInfo(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=prompt_tokens + completion_tokens,
            ),
        )


class GeminiUpstreamAdapter:
    """Google Gemini REST API adapter."""

    name = "gemini"

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key or os.getenv("GEMINI_API_KEY", "")

    async def complete(
        self,
        messages: list[ChatMessage],
        model: str,
        temperature: float | None = 0.2,
        max_tokens: int | None = None,
    ) -> UpstreamResult:
        if not self.api_key:
            raise RuntimeError("GEMINI_API_KEY is required for the gemini upstream adapter")
        contents = [
            {
                "role": "model" if m.role == "assistant" else "user",
                "parts": [{"text": m.text_content()}],
            }
            for m in messages
            if m.role != "system"
        ]
        system_parts = [m.text_content() for m in messages if m.role == "system"]
        payload: dict[str, object] = {"contents": contents}
        if system_parts:
            payload["system_instruction"] = {"parts": [{"text": "\n".join(system_parts)}]}
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{model}:generateContent?key={self.api_key}"
        )
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
        candidates = data.get("candidates") or []
        parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
        content = "".join(str(p.get("text", "")) for p in parts)
        meta = data.get("usageMetadata") or {}
        prompt_tokens = int(meta.get("promptTokenCount") or estimate_tokens(str(contents)))
        completion_tokens = int(meta.get("candidatesTokenCount") or estimate_tokens(content))
        return UpstreamResult(
            content=content,
            model=model,
            usage=UsageInfo(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=prompt_tokens + completion_tokens,
            ),
        )


class OpenAIUpstreamAdapter:
    """Generic OpenAI-compatible `/chat/completions` adapter."""

    name = "openai"

    def __init__(self, api_key: str | None = None, base_url: str | None = None) -> None:
        self.api_key = api_key or os.getenv("OPENAI_API_KEY", "")
        self.base_url = (
            base_url or os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
        ).rstrip("/")

    async def complete(
        self,
        messages: list[ChatMessage],
        model: str,
        temperature: float | None = 0.2,
        max_tokens: int | None = None,
    ) -> UpstreamResult:
        if not self.api_key:
            raise RuntimeError("OPENAI_API_KEY is required for the openai upstream adapter")
        payload: dict[str, object] = {
            "model": model,
            "messages": [{"role": m.role, "content": m.text_content()} for m in messages],
            "stream": False,
        }
        if temperature is not None:
            payload["temperature"] = temperature
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        headers = {"Authorization": f"Bearer {self.api_key}"}
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
        choices = data.get("choices") or []
        content = str(choices[0].get("message", {}).get("content", "")) if choices else ""
        usage_raw = data.get("usage") or {}
        prompt_tokens = int(usage_raw.get("prompt_tokens") or 0)
        completion_tokens = int(usage_raw.get("completion_tokens") or 0)
        total_tokens = int(usage_raw.get("total_tokens") or (prompt_tokens + completion_tokens))
        return UpstreamResult(
            content=content,
            model=str(data.get("model") or model),
            usage=UsageInfo(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
            ),
        )


def resolve_adapter(provider_header: str | None, model_name: str) -> tuple[UpstreamAdapter, str]:
    """Select an upstream adapter from header, `<provider>:<model>` prefix, or env var."""
    provider = (provider_header or "").strip().lower()
    resolved_model = model_name

    if ":" in model_name:
        prefix, rest = model_name.split(":", 1)
        if prefix.lower() in {"mock", "ollama", "gemini", "openai"}:
            if not provider:
                provider = prefix.lower()
            resolved_model = rest or model_name

    if not provider:
        provider = os.getenv("GUARDRAIL_UPSTREAM", "mock").strip().lower()

    if provider == "mock":
        return MockUpstreamAdapter(), resolved_model
    if provider == "ollama":
        return OllamaUpstreamAdapter(), resolved_model
    if provider == "gemini":
        return GeminiUpstreamAdapter(), resolved_model
    if provider == "openai":
        return OpenAIUpstreamAdapter(), resolved_model

    raise ValueError(f"Unsupported upstream provider '{provider}'")
