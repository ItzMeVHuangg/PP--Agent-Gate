from __future__ import annotations

from typing import Any, Protocol

import httpx

from agentgate.audit import AuditChain
from agentgate.engine import PolicyEngine
from agentgate.models import JSONRPCRequest, JSONRPCResponse, ToolCall


class UpstreamTransport(Protocol):
    async def send(self, request: JSONRPCRequest) -> dict[str, Any]: ...


class HttpUpstream:
    def __init__(self, url: str, timeout: float = 30.0) -> None:
        self.url = url
        self.timeout = timeout

    async def send(self, request: JSONRPCRequest) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(self.url, json=request.model_dump(mode="json"))
            response.raise_for_status()
            return response.json()


class MCPGateway:
    """Policy-enforcing gateway for MCP JSON-RPC tool calls."""

    def __init__(
        self,
        engine: PolicyEngine,
        upstream: UpstreamTransport,
        audit: AuditChain | None = None,
    ) -> None:
        self.engine = engine
        self.upstream = upstream
        self.audit = audit

    async def handle(self, request: JSONRPCRequest) -> dict[str, Any]:
        if request.method != "tools/call":
            return await self.upstream.send(request)

        params = request.params
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return JSONRPCResponse(
                id=request.id,
                error={"code": -32602, "message": "Invalid params: tools/call requires a tool name"},
            ).model_dump(mode="json", exclude_none=True)
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        call = ToolCall(
            tool_name=name,
            arguments=params.get("arguments") or {},
            requested_scopes=meta.get("requested_scopes", []),
            metadata=meta.get("tool_annotations", {}),
        )
        inspection = self.engine.inspect(call)
        if self.audit:
            self.audit.append(call, inspection)

        if inspection.decision.value == "block":
            return JSONRPCResponse(
                id=request.id,
                error={
                    "code": -32040,
                    "message": "Tool call blocked by AgentGate policy",
                    "data": inspection.model_dump(mode="json"),
                },
            ).model_dump(mode="json", exclude_none=True)
        if inspection.decision.value == "confirm":
            return JSONRPCResponse(
                id=request.id,
                error={
                    "code": -32041,
                    "message": "Tool call requires human confirmation",
                    "data": inspection.model_dump(mode="json"),
                },
            ).model_dump(mode="json", exclude_none=True)
        return await self.upstream.send(request)
