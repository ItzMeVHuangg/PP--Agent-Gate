from agentgate.config import PolicyConfig
from agentgate.engine import PolicyEngine
from agentgate.models import Decision, ToolCall


def test_allows_benign_read() -> None:
    result = PolicyEngine().inspect(
        ToolCall(tool_name="read_file", arguments={"path": "docs/readme.md"})
    )
    assert result.decision == Decision.ALLOW
    assert result.risk_score == 0


def test_blocks_ssrf_and_explains_reason() -> None:
    result = PolicyEngine().inspect(
        ToolCall(tool_name="fetch_url", arguments={"url": "http://169.254.169.254/latest/meta-data"})
    )
    assert result.decision == Decision.BLOCK
    assert result.signals[0].code == "ssrf_private_target"


def test_requires_confirmation_for_mutation() -> None:
    result = PolicyEngine().inspect(
        ToolCall(tool_name="send_email", arguments={"to": "dev@example.com"}, metadata={"read_only": False})
    )
    assert result.decision == Decision.CONFIRM


def test_enforces_tool_allowlist_and_scopes() -> None:
    engine = PolicyEngine(
        PolicyConfig(
            allowed_tools={"read_file"},
            allowed_scopes={"read_file": {"files:read"}},
        )
    )
    unknown = engine.inspect(ToolCall(tool_name="shell", arguments={}))
    excess_scope = engine.inspect(
        ToolCall(tool_name="read_file", arguments={}, requested_scopes=["files:write"])
    )
    assert unknown.decision == Decision.BLOCK
    assert excess_scope.decision == Decision.BLOCK


def test_fingerprint_is_deterministic() -> None:
    call = ToolCall(tool_name="search", arguments={"q": "agents"})
    engine = PolicyEngine()
    assert engine.inspect(call).call_fingerprint == engine.inspect(call).call_fingerprint
