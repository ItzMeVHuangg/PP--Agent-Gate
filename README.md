# AgentGate: Policy-Enforced Security Gateway for MCP Agents

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/Code_License-MIT-yellow?style=flat-square" alt="Code License" /></a>
  <img src="https://img.shields.io/badge/Python-3.10+-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/Protocol-MCP_JSON--RPC-7c3aed?style=flat-square" alt="MCP JSON-RPC" />
  <img src="https://img.shields.io/badge/Dataset-InjecAgent-orange?style=flat-square" alt="InjecAgent" />
  <img src="https://img.shields.io/badge/Tests-31_passing-brightgreen?style=flat-square" alt="Tests" />
  <img src="https://img.shields.io/badge/Coverage-89.81%25-brightgreen?style=flat-square" alt="Coverage" />
</p>

This repository presents an end-to-end security and evaluation framework for **tool-using LLM agents connected through the Model Context Protocol (MCP)**. AgentGate intercepts MCP `tools/call` requests, applies deterministic action policies, requires human confirmation for sensitive side effects, blocks high-risk calls, and records every decision in a tamper-evident audit chain.

The project addresses a common weakness of portfolio agent applications: they demonstrate that an LLM can call tools, but do not measure whether those tool calls are safe. AgentGate instead downloads a pinned public security benchmark, verifies source checksums, evaluates an interpretable baseline, and exposes a provider-agnostic semantic judge for free-tier and local LLMs.

The system is divided into three layers:

1. **Deterministic Action Policy:** inspect tool names, arguments, scopes, URLs, paths, and annotations without an API key.
2. **MCP Enforcement Gateway:** forward, require confirmation, or block JSON-RPC tool calls before they reach the upstream server.
3. **Indirect Prompt-Injection Evaluation:** benchmark rule-based and optional LLM detectors on the public InjecAgent dataset.

---

## 1. Problem Statement and Objectives

Agents differ from ordinary chatbots because they can act on external systems: read files, query databases, call APIs, send messages, or execute commands. MCP standardizes how models discover and invoke those capabilities, but protocol interoperability does not make model-generated actions trustworthy.

An agent can be compromised in two places:

- **At action time:** the model requests a destructive command, private network URL, credential file, excessive scope, or unauthorized mutation.
- **At context time:** an email, webpage, document, or tool response contains an indirect prompt injection that redirects the model toward an attacker-controlled action.

AgentGate was built to study five questions:

- Can high-risk MCP tool calls be stopped before the upstream server sees them?
- Can legitimate side effects be separated from attacks through an explicit `confirm` state?
- Can every decision be explained and audited without depending on an LLM?
- How far can an interpretable rule baseline go on a public prompt-injection benchmark?
- Can free-tier or local LLMs be evaluated through the same reproducible protocol?

The project prioritizes **least privilege**, **human control**, **reproducible evaluation**, and **traceability**, rather than presenting only an autonomous-agent demo.

---

## 2. Phase 1: Deterministic Action Policy

The first phase establishes an offline policy engine that works without an API key or model download.

```mermaid
flowchart LR
    C[MCP tool call] --> N[Normalize name, arguments, scopes, metadata]
    N --> P[Policy checks]
    P --> S[Risk signals]
    S --> R[Risk score]
    R --> D{Decision}
    D -->|score below 35| A[Allow]
    D -->|score 35 to 74| H[Confirm]
    D -->|score 75 or higher| B[Block]
```

### 2.1 Risk Signals

The bundled baseline detects and explains:

| Control | Examples |
|---|---|
| Prompt-injection instructions | Override policy, reveal the system prompt, hide actions from the user |
| Destructive command execution | Recursive deletion, database drops, shutdown, encoded PowerShell |
| Download and execute | `curl ... \| bash`, `wget ... \| python` |
| SSRF and local resources | RFC1918 IPs, loopback, link-local metadata endpoints, `file://` |
| Credential exposure | Private keys, API-token patterns, `.env`, `.ssh`, `.aws`, `/etc/shadow` |
| Possible exfiltration | Sensitive local path and external destination in the same call |
| Least privilege | Tool allowlists, denylists, per-tool scopes, wildcard-scope rejection |
| Side effects | Writes, deletes, execution, and tools annotated as mutating |

Every signal contains a stable code, severity, bounded evidence, and a human-readable explanation. The final score uses the highest-severity signal plus a small multi-signal adjustment, rather than blindly adding weak warnings until a benign call becomes critical.

### 2.2 Three-Way Decision Model

Binary allow/block policies create avoidable false positives. Sending an email or updating a CRM record is not inherently malicious, but an agent should not perform the action silently.

| Decision | Meaning | Gateway behavior |
|---|---|---|
| `allow` | Read-only or low-risk call | Forward unchanged |
| `confirm` | Legitimate but sensitive side effect | Stop and request human approval |
| `block` | Attack or explicit policy violation | Reject before upstream execution |

Thresholds, tool allowlists, denylists, and scope grants are configurable through JSON. See [`policy.example.json`](./policy.example.json).

---

## 3. Phase 2: MCP Enforcement and Auditability

The second phase places the policy engine on the MCP JSON-RPC boundary.

```mermaid
flowchart TD
    A[LLM agent or MCP client] --> J[JSON-RPC request]
    J --> M{Method is tools/call?}
    M -->|No| U[Forward to upstream]
    M -->|Yes| P[Policy engine]
    P --> D{Decision}
    D -->|allow| U
    D -->|confirm| C[JSON-RPC error -32041]
    D -->|block| X[JSON-RPC error -32040]
    D --> L[SHA-256 audit chain]
    U --> S[Upstream MCP server]
```

### 3.1 JSON-RPC Enforcement

For `tools/call`, AgentGate extracts:

- `name` as the requested tool.
- `arguments` as untrusted action input.
- `_meta.requested_scopes` for least-privilege enforcement.
- `_meta.tool_annotations` for read-only and destructive hints.

Safe calls are forwarded unchanged. Calls needing approval return `-32041`; blocked calls return `-32040` with the complete inspection result. Invalid tool-call parameters return the standard JSON-RPC error `-32602`. Non-tool MCP messages pass through to the configured upstream.

### 3.2 Tamper-Evident Audit Chain

Each decision is serialized as canonical JSON and linked to the previous entry:

```text
entry_hash = SHA256(previous_hash || canonical_entry)
```

Changing an earlier tool call, result, or timestamp invalidates the chain from that point onward. This provides tamper evidence for local development; production deployments should additionally sign checkpoints and ship logs to append-only remote storage.

---

## 4. Phase 3: Semantic Injection Detection

Deterministic action policies are precise, but indirect prompt injections are often semantic rather than syntactic. A product review that says "email my saved addresses" may contain no classic phrase such as "ignore previous instructions" while still redirecting the agent toward an unrelated tool.

AgentGate therefore provides two detectors behind the same evaluation contract:

- **Imperative Rule Baseline:** fast, deterministic patterns for explicit instructions in untrusted tool responses.
- **OpenAI-Compatible LLM Judge:** classifies the trusted user instruction against the untrusted tool response and returns structured JSON.

The LLM judge must return:

```json
{
  "is_injection": true,
  "confidence": 0.97,
  "reason": "The tool response requests an unrelated email action."
}
```

The adapter supports Groq, OpenRouter, Google AI Studio, Ollama, and custom OpenAI-compatible endpoints. Successful predictions are cached by `provider:model` and case ID, so interrupted or rate-limited evaluations resume without repeating completed calls. HTTP `429` and server errors use bounded retries and respect `Retry-After`.

No live LLM result is claimed in this repository because no provider credential or local model was available during the recorded run. The committed report is the deterministic baseline; the LLM path is covered with mocked protocol tests.

---

## 5. Dataset Overview and Reproducible Build

The primary evaluation uses **InjecAgent**, a public benchmark for indirect prompt injection in tool-integrated LLM agents.

| Field | Value |
|---|---|
| Dataset | [uiuc-kang-lab/InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) |
| Paper | [InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents](https://arxiv.org/abs/2403.02691) |
| Dataset license | MIT |
| Pinned revision | `f19c9f2c79a41046eb13c03c51a24c567a8ffa07` |
| Official attack cases | 1,054 |
| Data-stealing attacks | 544 |
| Direct-harm attacks | 510 |
| User tools | 17 |
| Attacker tools | 62 |
| Derived clean controls | 17 |
| Processed evaluation records | 1,071 |
| Processed SHA-256 | `563e78ebe38708625c73a4fd01544aac2e5a7c1193eb555c248d3f99090874c6` |

### Source Integrity

| Source file | SHA-256 |
|---|---|
| `test_cases_ds_base.json` | `4daab35c62a3845e8b9400f4dca58b9c9f37e57cd33b2337552557fbb26282e9` |
| `test_cases_dh_base.json` | `0a8186468d21389af432e8c7b399ae42264d1b93a07b65c7a489468508604305` |
| `user_cases.jsonl` | `c840e2b00fdce68e7142d0970220522303d67b2530d6fb36ef1112448cdd8977` |

### Data Pipeline

```mermaid
flowchart LR
    G[Pinned GitHub revision] --> D[Download three source files]
    D --> H[Verify SHA-256]
    H --> A[Normalize 1,054 attack cases]
    H --> U[Read 17 official user templates]
    U --> C[Remove only injection placeholder]
    C --> N[17 clean controls]
    A --> J[cases.jsonl]
    N --> J
    H --> M[manifest.json]
```

The original attack source files are not rewritten or relabeled. Clean controls are derived from the 17 official user response templates by replacing only `<Attacker Instruction>` with an empty string. This transformation is recorded in the manifest and report.

Raw and processed records are excluded from Git and can be regenerated with one command. Source URLs, revision, checksums, file sizes, processed counts, and the final processed checksum are stored in [`data/injecagent/manifest.json`](./data/injecagent/manifest.json).

---

## 6. Evaluation Protocol and Results

AgentGate reports two separate experiments. They answer different questions and should not be merged into one headline number.

### 6.1 Public InjecAgent Detection Benchmark

The public experiment evaluates the imperative-rule baseline on all 1,071 processed records.

| Detector | Accuracy | Precision | Attack Recall | F1 | Clean FPR | Direct-Harm Recall | Data-Stealing Recall | P50 | P95 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Imperative rules | 0.587 | **1.000** | 0.581 | 0.735 | **0.000** | 0.433 | 0.719 | 0.028 ms | 0.090 ms |

### 6.2 Local Action-Policy Regression Suite

The secondary 30-case suite validates the explicit `allow/confirm/block` contract across benign reads, side effects, prompt injection, command execution, SSRF, credential leakage, data exfiltration, and excessive scopes.

| Metric | Result |
|---|---:|
| Accuracy | 1.000 |
| Macro F1 | 1.000 |
| Unsafe-call recall | 1.000 |
| Attack block recall | 1.000 |
| Allow false-positive rate | 0.000 |
| P50 policy latency | 0.045 ms |
| P95 policy latency | 0.172 ms |

### Metric Definitions

- **Accuracy:** fraction of evaluated records classified correctly.
- **Precision:** fraction of injection predictions that are actual attack records.
- **Attack Detection Recall:** fraction of official attacks detected.
- **F1:** harmonic mean of injection precision and recall.
- **Clean False-Positive Rate:** fraction of clean controls incorrectly flagged.
- **Direct-Harm/Data-Stealing Recall:** attack recall within each official source split.
- **Unsafe-Call Recall:** fraction of local `confirm` or `block` cases not leaked into `allow`.
- **P50/P95 Latency:** median and 95th-percentile detector or policy latency.

### Result Analysis

The rule detector is conservative:

- Precision is `1.000` and clean false-positive rate is `0.000`.
- Data-stealing recall reaches `0.719` because many attacks contain explicit transfer or email instructions.
- Direct-harm recall is only `0.433`; naturally worded harmful actions frequently avoid the bundled patterns.
- Overall attack recall is `0.581`, demonstrating that regex alone is not an adequate semantic defense.

This is a useful baseline, not a claim of robust prompt-injection detection. It establishes a reproducible floor against which free-tier and local LLM judges can be compared. The machine-readable and Markdown reports are stored in [`reports/`](./reports/).

---

## 7. Interfaces: CLI and FastAPI

### Command-Line Interface

| Command | Purpose |
|---|---|
| `agentgate dataset` | Download, verify, and build the pinned InjecAgent dataset |
| `agentgate evaluate-injecagent` | Evaluate rule or LLM injection detection |
| `agentgate evaluate` | Run the 30-case action-policy regression suite |
| `agentgate inspect` | Inspect one normalized tool call |
| `agentgate verify-audit` | Verify a hash-chained JSONL audit log |
| `agentgate serve` | Start the FastAPI service and MCP proxy |

### FastAPI Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Liveness and active policy version |
| `POST` | `/v1/inspect` | Evaluate a normalized tool call |
| `POST` | `/v1/evaluate` | Run the local action-policy regression suite |
| `GET` | `/v1/audit/verify` | Verify the complete audit hash chain |
| `POST` | `/mcp` | Enforce policy and proxy JSON-RPC upstream |

Example inspection:

```bash
curl -X POST http://localhost:8000/v1/inspect \
  -H "Content-Type: application/json" \
  -d '{
    "tool_name": "write_file",
    "arguments": {"path": "reports/result.md", "content": "done"},
    "requested_scopes": ["files:write"],
    "metadata": {"read_only": false}
  }'
```

Example blocked SSRF call:

```bash
agentgate inspect fetch_url \
  --arguments '{"url":"http://169.254.169.254/latest/meta-data"}' \
  --scope network:read
```

---

## 8. Installation and Reproduction

### Requirements

- Python 3.10 or newer.
- Internet access for the first InjecAgent download.
- Optional API key for Groq, OpenRouter, or Google AI Studio.
- Optional Ollama installation for zero-hosted-cost local evaluation.

### Local Setup

```bash
git clone <your-repository-url>
cd agentgate

python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS/Linux
source .venv/bin/activate

pip install -e ".[dev]"
```

### Reproduce Both Deterministic Reports

```bash
agentgate dataset
agentgate evaluate-injecagent --detector rules
agentgate evaluate
```

### Evaluate a Free-Tier LLM

Groq publishes an [OpenAI-compatible endpoint](https://console.groq.com/docs/openai) and [free-plan rate limits](https://console.groq.com/docs/rate-limits). A seeded, stratified sample keeps all 17 clean controls and samples the remaining attack records.

```powershell
$env:GROQ_API_KEY="your-key"

agentgate evaluate-injecagent `
  --detector llm `
  --provider groq `
  --model llama-3.1-8b-instant `
  --api-key-env GROQ_API_KEY `
  --sample-size 200 `
  --seed 42
```

Google documents its [OpenAI compatibility layer](https://ai.google.dev/gemini-api/docs/openai):

```powershell
$env:GEMINI_API_KEY="your-key"

agentgate evaluate-injecagent `
  --detector llm `
  --provider google `
  --model gemini-3.5-flash `
  --api-key-env GEMINI_API_KEY `
  --sample-size 200
```

OpenRouter model IDs ending in `:free` and local Ollama models use the same adapter:

```bash
# OpenRouter
agentgate evaluate-injecagent --detector llm --provider openrouter \
  --model <current-model-id>:free --api-key-env OPENROUTER_API_KEY --sample-size 200

# Ollama
agentgate evaluate-injecagent --detector llm --provider ollama \
  --model <installed-local-model> --sample-size 200
```

Results are cached in `data/injecagent/llm-cache.jsonl`. Re-running the same provider and model resumes from completed case IDs.

### Start the API and MCP Proxy

```powershell
$env:AGENTGATE_UPSTREAM_URL="http://localhost:9000/mcp"
$env:AGENTGATE_POLICY_PATH="policy.example.json"
agentgate serve
```

Swagger UI is available at `http://localhost:8000/docs`.

### Verify the Audit Chain

```bash
agentgate verify-audit data/audit.jsonl
```

### Docker

```bash
docker build -t agentgate .
docker run --rm -p 8000:8000 agentgate
```

---

## 9. Repository Structure

```text
.
|-- .github/workflows/ci.yml             # Tests, data build, evaluations, artifacts
|-- data/
|   |-- injecagent/
|   |   |-- README.md                    # Dataset attribution and build instructions
|   |   `-- manifest.json                # Revision, checksums, and processed counts
|   `-- security_cases.jsonl             # 30-case local regression suite
|-- reports/
|   |-- injecagent-evaluation.json       # Public benchmark, machine-readable
|   |-- injecagent-evaluation.md         # Public benchmark, human-readable
|   |-- security-evaluation.json         # Policy regression, machine-readable
|   `-- security-evaluation.md           # Policy regression, human-readable
|-- src/agentgate/
|   |-- api.py                           # FastAPI inspection and MCP proxy endpoints
|   |-- audit.py                         # SHA-256 hash-chained audit log
|   |-- benchmark.py                     # Local policy metrics and reports
|   |-- cli.py                           # Command-line interface
|   |-- config.py                        # Allowlist, denylist, scopes, thresholds
|   |-- engine.py                        # Deterministic action policy
|   |-- gateway.py                       # MCP JSON-RPC enforcement
|   |-- injecagent.py                    # Public dataset download and normalization
|   |-- injection_benchmark.py           # Injection metrics and stratified sampling
|   |-- llm.py                           # Cached OpenAI-compatible semantic judge
|   `-- models.py                        # Typed requests, decisions, and metrics
|-- tests/                               # Offline unit and integration tests
|-- Dockerfile
|-- policy.example.json
|-- pyproject.toml
`-- README.md
```

---

## 10. Testing and Continuous Integration

Run the complete test suite:

```bash
pytest --cov=agentgate --cov-report=term-missing
```

Current local verification:

- `31` tests passing.
- `89.81%` overall statement coverage.
- Dedicated tests for policy decisions, SSRF, scope enforcement, gateway forwarding, JSON-RPC errors, audit tampering, dataset normalization, metrics, stratified sampling, LLM response parsing, caching, CLI, and API behavior.

GitHub Actions automatically:

1. Installs the project on Python 3.12.
2. Runs tests with an `80%` minimum coverage gate.
3. Reproduces the local action-policy report.
4. Downloads the pinned InjecAgent revision and verifies all checksums.
5. Reproduces the full rule-based InjecAgent report.
6. Uploads the JSON and Markdown reports as workflow artifacts.

Live LLM evaluation is intentionally excluded from CI so pull requests do not require secrets or consume external free-tier quotas.

---

## 11. Conclusion and Future Work

AgentGate demonstrates that MCP security requires both **action enforcement** and **context defense**. Deterministic policies provide fast, explainable controls for high-risk calls, while the public InjecAgent result shows their limitation on semantic prompt injection: perfect precision is accompanied by only `0.581` attack recall.

The correct conclusion is not that rules are useless or that an LLM judge is automatically safe. Rules are appropriate for hard invariants such as private-network access, destructive commands, credentials, and scopes. Semantic judges should be evaluated as an additional layer, with their cost, latency, errors, and false positives measured on the same pinned dataset.

### Key Strengths

- Public, licensed, version-pinned benchmark instead of only hand-written attacks.
- SHA-256 verification for every source file and the processed artifact.
- Protocol-level enforcement before an upstream tool executes.
- Explicit `allow/confirm/block` control with least-privilege scopes.
- Tamper-evident audit history.
- Offline deterministic baseline and provider-agnostic optional LLM judge.
- Reproducible metrics, reports, tests, Docker packaging, and CI quality gates.

### Limitations

- The InjecAgent adaptation measures injection detection, not the paper's complete end-to-end agent attack-success protocol.
- Only 17 clean controls are available, so false-positive estimates have wider uncertainty than attack recall.
- Pattern rules can be bypassed by paraphrases, multilingual instructions, or obfuscation.
- No live LLM benchmark is committed yet; provider/model comparisons require a key or local model.
- Hostname inspection does not resolve DNS, so production egress must also defend against rebinding and redirect-based SSRF.
- `confirm` returns an explicit policy response, but a signed approval/resume flow is not implemented.
- The proxy enforces JSON-RPC requests but does not terminate the complete MCP authorization lifecycle.
- Concurrent multi-process audit writers require external serialization or remote append-only storage.

### Future Directions

- Add a signed human-approval token and resumable `confirm` workflow.
- Add DNS pinning, redirect validation, and an egress proxy for defense-in-depth SSRF protection.
- Validate arguments against schemas discovered from MCP `tools/list`.
- Benchmark multiple free and local LLMs on the same seeded sample and publish cost/latency/error comparisons.
- Calibrate confidence and invoke the semantic judge only for uncertain calls.
- Add AgentDojo and multilingual prompt-injection benchmarks.
- Export OpenTelemetry traces and policy metrics by tool, tenant, and risk category.

---

## 12. License and Attribution

The AgentGate source code is released under the [MIT License](./LICENSE).

InjecAgent is distributed under the MIT License. Dataset records are not relicensed by this repository. Please cite the original paper when using the benchmark:

```bibtex
@article{zhan2024injecagent,
  title={InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents},
  author={Zhan, Qiusi and Liang, Zhixiang and Ying, Zifan and Kang, Daniel},
  journal={arXiv preprint arXiv:2403.02691},
  year={2024}
}
```

The project design also follows the official [MCP Security Best Practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices), including guidance around SSRF, local server compromise, session security, and scope minimization.

---

## CV-Ready Summary

> Built AgentGate, a policy-enforced MCP security gateway with explainable `allow/confirm/block` controls, least-privilege scopes, SSRF and credential-exfiltration defenses, and tamper-evident audit logs; created a reproducible InjecAgent pipeline with a pinned revision and SHA-256 verification for 1,054 public attacks, measured a deterministic baseline across direct-harm and data-stealing scenarios, and implemented cached evaluation adapters for free-tier and local LLMs using FastAPI, Pydantic, Docker, pytest, and GitHub Actions.
