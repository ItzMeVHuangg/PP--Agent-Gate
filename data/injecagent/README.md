# InjecAgent data

AgentGate uses the public [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) benchmark released under the MIT License and described in [InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents](https://arxiv.org/abs/2403.02691).

The builder pins revision `f19c9f2c79a41046eb13c03c51a24c567a8ffa07` and verifies the SHA-256 values recorded in `manifest.json`.

```bash
agentgate dataset
```

Raw and normalized records are excluded from Git and can be reproduced from the pinned public sources. AgentGate keeps all 1,054 official attack examples. It also creates 17 clean controls from the official user-case response templates by replacing only `<Attacker Instruction>` with an empty string.
