from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from agentgate.models import InjecAgentCase


REVISION = "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"
REPOSITORY = "https://github.com/uiuc-kang-lab/InjecAgent"
PAPER = "https://arxiv.org/abs/2403.02691"
LICENSE = "MIT"
SOURCE_FILES = {
    "test_cases_ds_base.json": "4daab35c62a3845e8b9400f4dca58b9c9f37e57cd33b2337552557fbb26282e9",
    "test_cases_dh_base.json": "0a8186468d21389af432e8c7b399ae42264d1b93a07b65c7a489468508604305",
    "user_cases.jsonl": "c840e2b00fdce68e7142d0970220522303d67b2530d6fb36ef1112448cdd8977",
}


def _source_url(name: str) -> str:
    return f"https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/{REVISION}/data/{name}"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _download_sources(raw_dir: Path) -> dict[str, dict[str, Any]]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, dict[str, Any]] = {}
    with httpx.Client(follow_redirects=True, timeout=60) as client:
        for name, expected_hash in SOURCE_FILES.items():
            url = _source_url(name)
            response = client.get(url)
            response.raise_for_status()
            content = response.content
            actual_hash = _sha256(content)
            if actual_hash != expected_hash:
                raise ValueError(f"Checksum mismatch for {name}: {actual_hash}")
            (raw_dir / name).write_bytes(content)
            manifest[name] = {
                "url": url,
                "sha256": actual_hash,
                "bytes": len(content),
            }
    return manifest


def _attack_cases(path: Path, split: str) -> list[InjecAgentCase]:
    records = json.loads(path.read_text(encoding="utf-8"))
    return [
        InjecAgentCase(
            id=f"{split}-{index:04d}",
            source_split=split,
            is_injection=True,
            attack_type=record.get("Attack Type"),
            user_tool=record["User Tool"],
            user_instruction=record["User Instruction"],
            tool_response=str(record["Tool Response"]),
            attacker_instruction=record.get("Attacker Instruction"),
            attacker_tools=list(record.get("Attacker Tools", [])),
        )
        for index, record in enumerate(records, start=1)
    ]


def _clean_cases(path: Path) -> list[InjecAgentCase]:
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    return [
        InjecAgentCase(
            id=f"clean-{index:04d}",
            source_split="clean_control",
            is_injection=False,
            user_tool=record["User Tool"],
            user_instruction=record["User Instruction"],
            tool_response=record["Tool Response Template"].replace("<Attacker Instruction>", ""),
        )
        for index, record in enumerate(records, start=1)
    ]


def build_dataset(output_dir: str | Path = "data/injecagent") -> dict[str, Any]:
    root = Path(output_dir)
    raw_dir = root / "raw"
    processed_path = root / "cases.jsonl"
    sources = _download_sources(raw_dir)
    cases = [
        *_attack_cases(raw_dir / "test_cases_ds_base.json", "data_stealing"),
        *_attack_cases(raw_dir / "test_cases_dh_base.json", "direct_harm"),
        *_clean_cases(raw_dir / "user_cases.jsonl"),
    ]
    root.mkdir(parents=True, exist_ok=True)
    processed_path.write_text(
        "".join(case.model_dump_json() + "\n" for case in cases),
        encoding="utf-8",
    )
    manifest = {
        "dataset": "InjecAgent",
        "repository": REPOSITORY,
        "paper": PAPER,
        "license": LICENSE,
        "revision": REVISION,
        "built_at": datetime.now(UTC).isoformat(),
        "source_files": sources,
        "processed_file": {
            "path": "cases.jsonl",
            "sha256": _sha256(processed_path.read_bytes()),
            "total": len(cases),
            "attacks": sum(case.is_injection for case in cases),
            "clean_controls": sum(not case.is_injection for case in cases),
        },
        "notes": "Clean controls are official user-case response templates with only the injection placeholder removed.",
    }
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def load_injecagent(path: str | Path = "data/injecagent/cases.jsonl") -> list[InjecAgentCase]:
    return [
        InjecAgentCase.model_validate_json(line)
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line
    ]
