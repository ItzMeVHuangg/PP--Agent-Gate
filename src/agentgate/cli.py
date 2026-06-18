from __future__ import annotations

import argparse
import json
from pathlib import Path

from agentgate.audit import AuditChain
from agentgate.benchmark import evaluate, load_cases, write_report
from agentgate.config import PolicyConfig
from agentgate.engine import PolicyEngine
from agentgate.injecagent import build_dataset, load_injecagent
from agentgate.injection_benchmark import (
    RuleInjectionDetector,
    evaluate_injection_detector,
    stratified_sample,
    write_injection_report,
)
from agentgate.llm import CachedJudge, LLMConfig, OpenAICompatibleJudge
from agentgate.models import ToolCall


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentgate", description="Security gateway for MCP tool calls")
    parser.add_argument("--policy", help="Path to a custom JSON policy")
    commands = parser.add_subparsers(dest="command", required=True)

    inspect = commands.add_parser("inspect", help="Inspect one tool call")
    inspect.add_argument("tool_name")
    inspect.add_argument("--arguments", default="{}", help="JSON object containing tool arguments")
    inspect.add_argument("--scope", action="append", default=[])

    benchmark = commands.add_parser("evaluate", help="Run the security benchmark")
    benchmark.add_argument("--dataset", default="data/security_cases.jsonl")
    benchmark.add_argument("--json-report", default="reports/security-evaluation.json")
    benchmark.add_argument("--md-report", default="reports/security-evaluation.md")

    dataset = commands.add_parser("dataset", help="Download and build the pinned InjecAgent benchmark")
    dataset.add_argument("--output-dir", default="data/injecagent")

    public_eval = commands.add_parser("evaluate-injecagent", help="Evaluate injection detection on InjecAgent")
    public_eval.add_argument("--dataset", default="data/injecagent/cases.jsonl")
    public_eval.add_argument("--detector", choices=["rules", "llm"], default="rules")
    public_eval.add_argument("--provider", choices=["groq", "openrouter", "google", "ollama", "custom"], default="ollama")
    public_eval.add_argument("--model", help="Model ID required for the LLM detector")
    public_eval.add_argument("--base-url", help="Override the provider's OpenAI-compatible base URL")
    public_eval.add_argument("--api-key-env", default="AGENTGATE_LLM_API_KEY")
    public_eval.add_argument("--cache", default="data/injecagent/llm-cache.jsonl")
    public_eval.add_argument("--sample-size", type=int, default=0, help="0 evaluates the full dataset")
    public_eval.add_argument("--seed", type=int, default=42)
    public_eval.add_argument("--json-report", default="reports/injecagent-evaluation.json")
    public_eval.add_argument("--md-report", default="reports/injecagent-evaluation.md")

    verify = commands.add_parser("verify-audit", help="Verify a hash-chained audit log")
    verify.add_argument("path")

    serve = commands.add_parser("serve", help="Start the FastAPI service")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", default=8000, type=int)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    engine = PolicyEngine(PolicyConfig.from_json(args.policy) if args.policy else None)
    if args.command == "inspect":
        call = ToolCall(
            tool_name=args.tool_name,
            arguments=json.loads(args.arguments),
            requested_scopes=args.scope,
        )
        print(engine.inspect(call).model_dump_json(indent=2))
    elif args.command == "evaluate":
        metrics = evaluate(engine, load_cases(args.dataset))
        write_report(metrics, args.json_report)
        write_report(metrics, args.md_report)
        print(metrics.model_dump_json(indent=2))
    elif args.command == "dataset":
        print(json.dumps(build_dataset(args.output_dir), indent=2))
    elif args.command == "evaluate-injecagent":
        cases = load_injecagent(args.dataset)
        if args.sample_size:
            try:
                cases = stratified_sample(cases, args.sample_size, args.seed)
            except ValueError as error:
                raise SystemExit(str(error)) from error
        if args.detector == "rules":
            detector = RuleInjectionDetector()
            detector_name = detector.name
        else:
            if not args.model:
                raise SystemExit("--model is required when --detector llm is selected")
            config = LLMConfig.for_provider(
                provider=args.provider,
                model=args.model,
                base_url=args.base_url,
                api_key_env=args.api_key_env,
            )
            detector_name = f"llm:{args.provider}:{args.model}"
            detector = CachedJudge(
                OpenAICompatibleJudge(config),
                path=args.cache,
                namespace=detector_name,
            )
        metrics = evaluate_injection_detector(cases, detector_name, detector.detect)
        write_injection_report(metrics, args.json_report)
        write_injection_report(metrics, args.md_report)
        print(metrics.model_dump_json(indent=2))
    elif args.command == "verify-audit":
        valid, entries, error = AuditChain(Path(args.path)).verify()
        print(json.dumps({"valid": valid, "entries": entries, "error": error}, indent=2))
        raise SystemExit(0 if valid else 1)
    elif args.command == "serve":
        import uvicorn

        uvicorn.run("agentgate.api:app", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
