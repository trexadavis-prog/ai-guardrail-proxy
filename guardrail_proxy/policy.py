"""YAML policy pack loader and registry."""

from __future__ import annotations

from pathlib import Path

import yaml

from .models import PolicyPack


class PolicyRegistry:
    """Loads and validates swappable YAML policy packs from disk."""

    def __init__(self, policies_dir: str | Path) -> None:
        self.policies_dir = Path(policies_dir)
        self._packs: dict[str, PolicyPack] = {}
        self.reload()

    def reload(self) -> None:
        if not self.policies_dir.is_dir():
            raise FileNotFoundError(f"Policies directory not found: {self.policies_dir}")
        loaded: dict[str, PolicyPack] = {}
        for path in sorted(self.policies_dir.glob("*.yaml")):
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            pack = PolicyPack.model_validate(raw)
            loaded[pack.name] = pack
        if not loaded:
            raise ValueError(f"No policy packs found in {self.policies_dir}")
        self._packs = loaded

    def names(self) -> list[str]:
        return sorted(self._packs.keys())

    def get(self, name: str) -> PolicyPack:
        if name not in self._packs:
            available = ", ".join(self.names())
            raise KeyError(f"Unknown policy pack '{name}'. Available: {available}")
        return self._packs[name]

    def all(self) -> dict[str, PolicyPack]:
        return dict(self._packs)
