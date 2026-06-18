from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentgate.models import InspectionResult, ToolCall


GENESIS_HASH = "0" * 64


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class AuditChain:
    """Append-only JSONL audit log with a SHA-256 hash chain."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS_HASH
        lines = [line for line in self.path.read_text(encoding="utf-8").splitlines() if line]
        return json.loads(lines[-1])["entry_hash"] if lines else GENESIS_HASH

    def append(self, call: ToolCall, result: InspectionResult) -> str:
        previous_hash = self._last_hash()
        payload = {
            "timestamp": datetime.now(UTC).isoformat(),
            "call": call.model_dump(mode="json"),
            "inspection": result.model_dump(mode="json"),
            "previous_hash": previous_hash,
        }
        entry_hash = hashlib.sha256((previous_hash + _canonical(payload)).encode()).hexdigest()
        entry = {**payload, "entry_hash": entry_hash}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(_canonical(entry) + "\n")
        return entry_hash

    def verify(self) -> tuple[bool, int, str | None]:
        if not self.path.exists():
            return True, 0, None
        previous_hash = GENESIS_HASH
        count = 0
        for count, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), start=1):
            entry = json.loads(line)
            stored_hash = entry.pop("entry_hash")
            if entry.get("previous_hash") != previous_hash:
                return False, count, "previous_hash mismatch"
            expected_hash = hashlib.sha256((previous_hash + _canonical(entry)).encode()).hexdigest()
            if stored_hash != expected_hash:
                return False, count, "entry_hash mismatch"
            previous_hash = stored_hash
        return True, count, None
