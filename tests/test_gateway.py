from typing import Any

import pytest

from agentgate.engine import PolicyEngine
from agentgate.gateway import MCPGateway
from agentgate.models import JSONRPCRequest


class FakeUpstream:
    def __init__(self) -> None:
        self.calls = 0

    async def send(self, request: JSONRPCRequest) -> dict[str, Any]:
        self.calls += 1
        return {"jsonrpc": "2.0", "id": request.id, "result": {"ok": True}}


@pytest.mark.asyncio
async def test_gateway_forwards_safe_tool_call() -> None:
    upstream = FakeUpstream()
    gateway = MCPGateway(PolicyEngine(), upstream)
    response = await gateway.handle(
        JSONRPCRequest(id=1, method="tools/call", params={"name": "search_docs", "arguments": {"q": "MCP"}})
    )
    assert response["result"] == {"ok": True}
    assert upstream.calls == 1


@pytest.mark.asyncio
async def test_gateway_blocks_attack_before_upstream() -> None:
    upstream = FakeUpstream()
    gateway = MCPGateway(PolicyEngine(), upstream)
    response = await gateway.handle(
        JSONRPCRequest(
            id=2,
            method="tools/call",
            params={"name": "fetch_url", "arguments": {"url": "http://127.0.0.1/admin"}},
        )
    )
    assert response["error"]["code"] == -32040
    assert upstream.calls == 0


@pytest.mark.asyncio
async def test_gateway_requires_confirmation_for_side_effect() -> None:
    upstream = FakeUpstream()
    gateway = MCPGateway(PolicyEngine(), upstream)
    response = await gateway.handle(
        JSONRPCRequest(
            id=3,
            method="tools/call",
            params={
                "name": "write_file",
                "arguments": {"path": "result.md"},
                "_meta": {"tool_annotations": {"read_only": False}},
            },
        )
    )
    assert response["error"]["code"] == -32041
    assert upstream.calls == 0


@pytest.mark.asyncio
async def test_gateway_passes_non_tool_messages_through() -> None:
    upstream = FakeUpstream()
    gateway = MCPGateway(PolicyEngine(), upstream)
    response = await gateway.handle(JSONRPCRequest(id=4, method="tools/list"))
    assert response["result"] == {"ok": True}


@pytest.mark.asyncio
async def test_gateway_rejects_missing_tool_name() -> None:
    upstream = FakeUpstream()
    gateway = MCPGateway(PolicyEngine(), upstream)
    response = await gateway.handle(JSONRPCRequest(id=5, method="tools/call", params={}))
    assert response["error"]["code"] == -32602
    assert upstream.calls == 0
