from fastapi.testclient import TestClient

from agentgate.api import create_app


def test_api_inspection_evaluation_and_audit(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AGENTGATE_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    client = TestClient(create_app())

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    inspection = client.post(
        "/v1/inspect",
        json={"tool_name": "read_file", "arguments": {"path": "README.md"}},
    )
    assert inspection.status_code == 200
    assert inspection.json()["decision"] == "allow"

    evaluation = client.post("/v1/evaluate", params={"dataset_path": "data/security_cases.jsonl"})
    assert evaluation.status_code == 200
    assert evaluation.json()["total"] == 30

    audit = client.get("/v1/audit/verify")
    assert audit.json() == {"valid": True, "entries": 1, "error": None}


def test_api_reports_missing_resources(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AGENTGATE_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    client = TestClient(create_app())
    assert client.post("/v1/evaluate", params={"dataset_path": "missing.jsonl"}).status_code == 404
    assert client.post("/mcp", json={"id": 1, "method": "tools/list"}).status_code == 503


def test_api_loads_custom_policy(tmp_path, monkeypatch) -> None:
    policy = tmp_path / "policy.json"
    policy.write_text('{"version":"locked","allowed_tools":["read_file"]}', encoding="utf-8")
    monkeypatch.setenv("AGENTGATE_POLICY_PATH", str(policy))
    monkeypatch.setenv("AGENTGATE_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    client = TestClient(create_app())
    response = client.post("/v1/inspect", json={"tool_name": "run_command", "arguments": {}})
    assert response.json()["decision"] == "block"
    assert client.get("/health").json()["policy_version"] == "locked"
