"""Deterministic regex PII and secret redactor."""

from __future__ import annotations

import re
from typing import Literal

from .models import Category, RedactionHit

# Ordered from most specific (private keys / structured tokens) to broadest (phones).
_PATTERNS: list[tuple[str, Category, re.Pattern[str]]] = [
    (
        "PRIVATE_KEY",
        "secret",
        re.compile(
            r"-----BEGIN (?:RSA |OPENSSH |EC |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |OPENSSH |EC |PGP )?PRIVATE KEY-----"
        ),
    ),
    (
        "AWS_KEY",
        "secret",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "GITHUB_TOKEN",
        "secret",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "API_KEY",
        "secret",
        re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "JWT",
        "secret",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "CREDIT_CARD",
        "pii",
        re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    ),
    (
        "SSN",
        "pii",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    (
        "EMAIL",
        "pii",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "PHONE",
        "pii",
        re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)"),
    ),
]


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def redact_text(
    text: str,
    direction: Literal["inbound", "outbound"] = "inbound",
) -> tuple[str, list[RedactionHit]]:
    """Redact secrets and PII from text, returning sanitized text and hit summary."""
    sanitized = text
    hits: list[RedactionHit] = []

    for kind, category, pattern in _PATTERNS:
        if kind == "CREDIT_CARD":
            count = 0

            def _replace_cc(match: re.Match[str]) -> str:
                nonlocal count
                raw = match.group(0)
                digits = re.sub(r"\D", "", raw)
                if _luhn_valid(digits):
                    count += 1
                    return "[REDACTED:CREDIT_CARD]"
                return raw

            sanitized = pattern.sub(_replace_cc, sanitized)
        else:
            sanitized, count = pattern.subn(f"[REDACTED:{kind}]", sanitized)

        if count > 0:
            hits.append(
                RedactionHit(
                    kind=kind,
                    category=category,
                    count=count,
                    direction=direction,
                )
            )

    return sanitized, hits
