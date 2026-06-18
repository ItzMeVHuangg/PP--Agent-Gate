import json
import sys

import pytest

from agentgate.cli import main
from agentgate.config import PolicyConfig


def test_loads_policy_from_json(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_text(
        json.dumps(
            {
                "version": "test-v1",
                "allowed_tools": ["read_file"],
                "denied_tools": ["shell"],
                "allowed_scopes": {"read_file": ["files:read"]},
            }
        ),
        encoding="utf-8",
    )
    config = PolicyConfig.from_json(path)
    assert config.version == "test-v1"
    assert config.allowed_tools == {"read_file"}
    assert config.allowed_scopes["read_file"] == {"files:read"}


def test_cli_inspect(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        ["agentgate", "inspect", "read_file", "--arguments", '{"path":"README.md"}'],
    )
    main()
    assert '"decision": "allow"' in capsys.readouterr().out


def test_cli_evaluate(tmp_path, monkeypatch, capsys) -> None:
    dataset = str((__import__("pathlib").Path(__file__).parents[1] / "data" / "security_cases.jsonl"))
    json_report = tmp_path / "evaluation.json"
    md_report = tmp_path / "evaluation.md"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "agentgate",
            "evaluate",
            "--dataset",
            dataset,
            "--json-report",
            str(json_report),
            "--md-report",
            str(md_report),
        ],
    )
    main()
    assert json_report.exists() and md_report.exists()
    assert '"total": 30' in capsys.readouterr().out


def test_cli_verify_audit(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["agentgate", "verify-audit", str(tmp_path / "missing.jsonl")])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    assert '"valid": true' in capsys.readouterr().out
