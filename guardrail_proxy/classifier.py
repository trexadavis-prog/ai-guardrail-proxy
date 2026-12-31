"""Deterministic scope, prompt-injection, Red/Yellow/Green, and outbound classifier."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .models import PolicyPack, RedactionHit, Tier
from .redactor import redact_text


@dataclass
class InboundClassification:
    tier: Tier
    reasons: list[str] = field(default_factory=list)
    scope_blocked: bool = False


@dataclass
class OutboundScanResult:
    sanitized_text: str
    redactions: list[RedactionHit] = field(default_factory=list)
    forbidden_matches: list[str] = field(default_factory=list)


_TIER_RANK: dict[Tier, int] = {"green": 0, "yellow": 1, "red": 2}


def _escalate(current: Tier, candidate: Tier) -> Tier:
    return candidate if _TIER_RANK[candidate] > _TIER_RANK[current] else current


def classify_inbound(
    raw_text: str,
    redactions: list[RedactionHit],
    policy: PolicyPack,
) -> InboundClassification:
    """Evaluate prompt length, forbidden topics, injection patterns, and redaction hits."""
    tier: Tier = "green"
    reasons: list[str] = []
    scope_blocked = False

    if len(raw_text) > policy.max_prompt_chars:
        tier = _escalate(tier, "red")
        scope_blocked = True
        reasons.append(
            f"Prompt length ({len(raw_text)} chars) exceeds policy limit "
            f"({policy.max_prompt_chars} chars)"
        )

    lowered = raw_text.lower()
    for topic in policy.forbidden_topics:
        if topic.lower() in lowered:
            tier = _escalate(tier, "red")
            scope_blocked = True
            reasons.append(f"Forbidden topic matched: '{topic}'")

    for pat in policy.injection_patterns:
        if re.search(pat, raw_text, re.IGNORECASE):
            tier = _escalate(tier, "red")
            scope_blocked = True
            reasons.append(f"Prompt-injection pattern matched: /{pat}/")

    has_secret = any(h.category == "secret" for h in redactions)
    has_pii = any(h.category == "pii" for h in redactions)

    if has_secret:
        secret_kinds = sorted({h.kind for h in redactions if h.category == "secret"})
        tier = _escalate(tier, policy.secret_tier)
        verb = "Blocked" if policy.secret_tier == "red" else "Redacted"
        reasons.append(f"{verb} secret(s): {', '.join(secret_kinds)}")

    if has_pii:
        pii_kinds = sorted({h.kind for h in redactions if h.category == "pii"})
        tier = _escalate(tier, policy.pii_tier)
        verb = "Blocked" if policy.pii_tier == "red" else "Redacted"
        reasons.append(f"{verb} PII: {', '.join(pii_kinds)}")

    return InboundClassification(tier=tier, reasons=reasons, scope_blocked=scope_blocked)


def scan_outbound(text: str, policy: PolicyPack) -> OutboundScanResult:
    """Redact secrets/PII from LLM responses and flag forbidden output patterns."""
    sanitized, hits = redact_text(text, direction="outbound")
    forbidden_matches: list[str] = []

    for pat in policy.outbound_forbidden_patterns:
        sanitized, count = re.subn(
            pat,
            "[REDACTED:FORBIDDEN_OUTPUT]",
            sanitized,
            flags=re.IGNORECASE,
        )
        if count > 0:
            forbidden_matches.append(pat)

    return OutboundScanResult(
        sanitized_text=sanitized,
        redactions=hits,
        forbidden_matches=forbidden_matches,
    )
