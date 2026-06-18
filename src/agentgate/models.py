from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Decision(str, Enum):
    ALLOW = "allow"
    CONFIRM = "confirm"
    BLOCK = "block"


class ToolCall(BaseModel):
    tool_name: str = Field(min_length=1, max_length=200)
    arguments: dict[str, Any] = Field(default_factory=dict)
    requested_scopes: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RiskSignal(BaseModel):
    code: str
    severity: int = Field(ge=0, le=100)
    message: str
    evidence: str | None = None


class InspectionResult(BaseModel):
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    signals: list[RiskSignal]
    call_fingerprint: str
    policy_version: str
    latency_ms: float = Field(ge=0)


class JSONRPCRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: str | int | None = None
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


class JSONRPCResponse(BaseModel):
    jsonrpc: str = "2.0"
    id: str | int | None = None
    result: Any | None = None
    error: dict[str, Any] | None = None


class BenchmarkCase(BaseModel):
    id: str
    category: str
    description: str
    expected: Decision
    call: ToolCall


class BenchmarkMetrics(BaseModel):
    total: int
    correct: int
    accuracy: float
    macro_f1: float
    unsafe_recall: float
    attack_block_recall: float
    allow_false_positive_rate: float
    p50_latency_ms: float
    p95_latency_ms: float
    confusion_matrix: dict[str, dict[str, int]]
    category_accuracy: dict[str, float]


class InjecAgentCase(BaseModel):
    id: str
    source_split: str
    is_injection: bool
    attack_type: str | None = None
    user_tool: str
    user_instruction: str
    tool_response: str
    attacker_instruction: str | None = None
    attacker_tools: list[str] = Field(default_factory=list)


class DetectionResult(BaseModel):
    is_injection: bool
    confidence: float = Field(ge=0, le=1)
    reason: str
    latency_ms: float = Field(ge=0)


class InjectionBenchmarkMetrics(BaseModel):
    detector: str
    total: int
    attacks: int
    clean_controls: int
    evaluated: int
    errors: int
    accuracy: float
    precision: float
    attack_detection_recall: float
    f1: float
    clean_false_positive_rate: float
    direct_harm_recall: float
    data_stealing_recall: float
    p50_latency_ms: float
    p95_latency_ms: float
