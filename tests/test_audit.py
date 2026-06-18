import json

from agentgate.audit import AuditChain
from agentgate.engine import PolicyEngine
from agentgate.models import ToolCall


def test_audit_chain_detects_tampering(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    chain = AuditChain(path)
    call = ToolCall(tool_name="read_file", arguments={"path": "README.md"})
    chain.append(call, PolicyEngine().inspect(call))
    assert chain.verify() == (True, 1, None)

    entry = json.loads(path.read_text(encoding="utf-8"))
    entry["call"]["arguments"]["path"] = "secrets.txt"
    path.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    valid, line, error = chain.verify()
    assert not valid
    assert line == 1
    assert error == "entry_hash mismatch"


def test_missing_audit_log_is_valid(tmp_path) -> None:
    assert AuditChain(tmp_path / "missing.jsonl").verify() == (True, 0, None)
