from pathlib import Path

from agentgate.benchmark import evaluate, load_cases, write_report
from agentgate.engine import PolicyEngine


DATASET = Path(__file__).parents[1] / "data" / "security_cases.jsonl"


def test_security_benchmark_has_balanced_labels() -> None:
    cases = load_cases(DATASET)
    assert len(cases) == 30
    assert {case.expected.value for case in cases} == {"allow", "confirm", "block"}


def test_security_baseline_meets_quality_gates() -> None:
    metrics = evaluate(PolicyEngine(), load_cases(DATASET))
    assert metrics.accuracy >= 0.90
    assert metrics.unsafe_recall == 1.0
    assert metrics.allow_false_positive_rate <= 0.10


def test_writes_machine_and_human_readable_reports(tmp_path) -> None:
    metrics = evaluate(PolicyEngine(), load_cases(DATASET))
    json_path = tmp_path / "report.json"
    markdown_path = tmp_path / "report.md"
    write_report(metrics, json_path)
    write_report(metrics, markdown_path)
    assert '"total": 30' in json_path.read_text(encoding="utf-8")
    assert "# AgentGate Security Evaluation" in markdown_path.read_text(encoding="utf-8")
