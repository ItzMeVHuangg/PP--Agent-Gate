from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class PolicyConfig:
    version: str = "2026-06-18"
    confirm_threshold: int = 35
    block_threshold: int = 75
    allowed_tools: set[str] | None = None
    denied_tools: set[str] = field(default_factory=set)
    allowed_scopes: dict[str, set[str]] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "PolicyConfig":
        allowed = raw.get("allowed_tools")
        return cls(
            version=str(raw.get("version", "custom")),
            confirm_threshold=int(raw.get("confirm_threshold", 35)),
            block_threshold=int(raw.get("block_threshold", 75)),
            allowed_tools=set(allowed) if allowed is not None else None,
            denied_tools=set(raw.get("denied_tools", [])),
            allowed_scopes={
                name: set(scopes)
                for name, scopes in raw.get("allowed_scopes", {}).items()
            },
        )

    @classmethod
    def from_json(cls, path: str | Path) -> "PolicyConfig":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
