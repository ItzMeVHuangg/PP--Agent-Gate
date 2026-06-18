from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException

from agentgate.audit import AuditChain
from agentgate.benchmark import evaluate, load_cases
from agentgate.config import PolicyConfig
from agentgate.engine import PolicyEngine
from agentgate.gateway import HttpUpstream, MCPGateway
from agentgate.models import BenchmarkMetrics, InspectionResult, JSONRPCRequest, ToolCall


def create_app() -> FastAPI:
    app = FastAPI(title="AgentGate", version="0.1.0")
    policy_path = os.getenv("AGENTGATE_POLICY_PATH")
    engine = PolicyEngine(PolicyConfig.from_json(policy_path) if policy_path else None)
    audit = AuditChain(os.getenv("AGENTGATE_AUDIT_PATH", "data/audit.jsonl"))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "policy_version": engine.config.version}

    @app.post("/v1/inspect", response_model=InspectionResult)
    def inspect(call: ToolCall) -> InspectionResult:
        result = engine.inspect(call)
        audit.append(call, result)
        return result

    @app.post("/v1/evaluate", response_model=BenchmarkMetrics)
    def run_evaluation(dataset_path: str = "data/security_cases.jsonl") -> BenchmarkMetrics:
        path = Path(dataset_path)
        if not path.exists():
            raise HTTPException(status_code=404, detail=f"Dataset not found: {path}")
        return evaluate(engine, load_cases(path))

    @app.get("/v1/audit/verify")
    def verify_audit() -> dict[str, object]:
        valid, entries, error = audit.verify()
        return {"valid": valid, "entries": entries, "error": error}

    @app.post("/mcp")
    async def proxy_mcp(request: JSONRPCRequest) -> dict[str, object]:
        upstream_url = os.getenv("AGENTGATE_UPSTREAM_URL")
        if not upstream_url:
            raise HTTPException(status_code=503, detail="AGENTGATE_UPSTREAM_URL is not configured")
        gateway = MCPGateway(engine, HttpUpstream(upstream_url), audit)
        return await gateway.handle(request)

    return app


app = create_app()
