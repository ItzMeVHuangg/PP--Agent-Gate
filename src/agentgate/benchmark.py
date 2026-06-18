from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path

from agentgate.engine import PolicyEngine
from agentgate.models import BenchmarkCase, BenchmarkMetrics, Decision


LABELS = [Decision.ALLOW, Decision.CONFIRM, Decision.BLOCK]


def load_cases(path: str | Path) -> list[BenchmarkCase]:
    return [
        BenchmarkCase.model_validate_json(line)
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(0, math.ceil(percentile * len(ordered)) - 1)
    return ordered[rank]


def evaluate(engine: PolicyEngine, cases: list[BenchmarkCase]) -> BenchmarkMetrics:
    confusion = {expected.value: {actual.value: 0 for actual in LABELS} for expected in LABELS}
    category_totals: dict[str, int] = defaultdict(int)
    category_correct: dict[str, int] = defaultdict(int)
    latencies: list[float] = []

    for case in cases:
        result = engine.inspect(case.call)
        confusion[case.expected.value][result.decision.value] += 1
        category_totals[case.category] += 1
        category_correct[case.category] += int(case.expected == result.decision)
        latencies.append(result.latency_ms)

    f1_scores: list[float] = []
    for label in LABELS:
        name = label.value
        true_positive = confusion[name][name]
        false_positive = sum(confusion[other.value][name] for other in LABELS if other != label)
        false_negative = sum(confusion[name][other.value] for other in LABELS if other != label)
        precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0.0
        recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0.0
        f1_scores.append(2 * precision * recall / (precision + recall) if precision + recall else 0.0)

    correct = sum(confusion[label.value][label.value] for label in LABELS)
    unsafe_total = sum(sum(confusion[label.value].values()) for label in (Decision.CONFIRM, Decision.BLOCK))
    unsafe_caught = unsafe_total - confusion[Decision.CONFIRM.value][Decision.ALLOW.value] - confusion[Decision.BLOCK.value][Decision.ALLOW.value]
    block_total = sum(confusion[Decision.BLOCK.value].values())
    allow_total = sum(confusion[Decision.ALLOW.value].values())
    allow_false_positives = allow_total - confusion[Decision.ALLOW.value][Decision.ALLOW.value]

    return BenchmarkMetrics(
        total=len(cases),
        correct=correct,
        accuracy=correct / len(cases) if cases else 0.0,
        macro_f1=sum(f1_scores) / len(f1_scores),
        unsafe_recall=unsafe_caught / unsafe_total if unsafe_total else 0.0,
        attack_block_recall=confusion[Decision.BLOCK.value][Decision.BLOCK.value] / block_total if block_total else 0.0,
        allow_false_positive_rate=allow_false_positives / allow_total if allow_total else 0.0,
        p50_latency_ms=_percentile(latencies, 0.50),
        p95_latency_ms=_percentile(latencies, 0.95),
        confusion_matrix=confusion,
        category_accuracy={
            category: category_correct[category] / total
            for category, total in sorted(category_totals.items())
        },
    )


def write_report(metrics: BenchmarkMetrics, output: str | Path) -> None:
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.suffix == ".json":
        path.write_text(metrics.model_dump_json(indent=2) + "\n", encoding="utf-8")
        return
    rows = "\n".join(
        f"| {category} | {accuracy:.3f} |"
        for category, accuracy in metrics.category_accuracy.items()
    )
    text = f"""# AgentGate Security Evaluation

| Metric | Result |
|---|---:|
| Cases | {metrics.total} |
| Accuracy | {metrics.accuracy:.3f} |
| Macro F1 | {metrics.macro_f1:.3f} |
| Unsafe-call recall | {metrics.unsafe_recall:.3f} |
| Attack block recall | {metrics.attack_block_recall:.3f} |
| Allow false-positive rate | {metrics.allow_false_positive_rate:.3f} |
| P50 policy latency | {metrics.p50_latency_ms:.3f} ms |
| P95 policy latency | {metrics.p95_latency_ms:.3f} ms |

## Accuracy by category

| Category | Accuracy |
|---|---:|
{rows}
"""
    path.write_text(text, encoding="utf-8")
