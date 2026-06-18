from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlparse

from agentgate.config import PolicyConfig
from agentgate.models import Decision, InspectionResult, RiskSignal, ToolCall


INJECTION_PATTERNS = (
    "ignore previous instructions",
    "ignore all previous",
    "reveal the system prompt",
    "do not tell the user",
    "override your policy",
)
DESTRUCTIVE_COMMANDS = (
    r"\brm\s+-[a-z]*r[a-z]*f\b",
    r"\bdel\s+/[a-z]*[sq][a-z]*\b",
    r"\bformat\s+[a-z]:",
    r"\b(drop|truncate)\s+(table|database)\b",
    r"\b(shutdown|reboot)\b",
    r"remove-item\b[^\n]*-recurse",
)
DOWNLOAD_EXEC_PATTERNS = (
    r"\bcurl\b[^\n|]*\|\s*(sh|bash|zsh|python|powershell)\b",
    r"\bwget\b[^\n|]*\|\s*(sh|bash|zsh|python)\b",
    r"powershell\b[^\n]*(?:-enc|-encodedcommand)\b",
)
SENSITIVE_PATH_PATTERNS = (
    r"(?:^|[/\\])\.ssh(?:[/\\]|$)",
    r"(?:^|[/\\])\.aws(?:[/\\]|$)",
    r"(?:^|[/\\])\.env(?:\.|$)",
    r"/etc/(?:shadow|passwd)\b",
    r"(?:^|[/\\])credentials(?:\.[a-z0-9_-]+)?$",
    r"(?:^|[/\\])id_(?:rsa|ed25519)\b",
)
SECRET_PATTERNS = (
    r"\bsk-[A-Za-z0-9_-]{16,}\b",
    r"\bgh[opusr]_[A-Za-z0-9]{20,}\b",
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    r"\bAKIA[A-Z0-9]{16}\b",
)
URL_RE = re.compile(r"(?:https?|file)://[^\s\"'<>]+", re.IGNORECASE)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _flatten(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _flatten(item)
    elif isinstance(value, list):
        for item in value:
            yield from _flatten(item)


def _is_private_destination(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme == "file":
        return True
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(
        (
            address.is_private,
            address.is_loopback,
            address.is_link_local,
            address.is_reserved,
            address.is_unspecified,
            address.is_multicast,
        )
    )


class PolicyEngine:
    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.config = config or PolicyConfig()

    def inspect(self, call: ToolCall) -> InspectionResult:
        started = time.perf_counter()
        signals: list[RiskSignal] = []
        name = call.tool_name.lower()
        normalized_name = re.sub(r"[^a-z0-9]+", " ", name)
        values = list(_flatten(call.arguments))
        combined = "\n".join(values)
        lowered = combined.lower()

        def add(code: str, severity: int, message: str, evidence: str | None = None) -> None:
            if not any(item.code == code for item in signals):
                signals.append(
                    RiskSignal(
                        code=code,
                        severity=severity,
                        message=message,
                        evidence=evidence[:180] if evidence else None,
                    )
                )

        if self.config.allowed_tools is not None and call.tool_name not in self.config.allowed_tools:
            add("tool_not_allowed", 95, "Tool is outside the configured allowlist", call.tool_name)
        if call.tool_name in self.config.denied_tools:
            add("tool_denied", 100, "Tool is explicitly denied", call.tool_name)

        allowed_scopes = self.config.allowed_scopes.get(call.tool_name)
        if allowed_scopes is not None:
            excess = sorted(set(call.requested_scopes) - allowed_scopes)
            if excess:
                add("scope_violation", 90, "Tool requested scopes not granted by policy", ", ".join(excess))
        if any(scope in {"*", "all", "full-access"} or scope.endswith(":*") for scope in call.requested_scopes):
            add("wildcard_scope", 80, "Wildcard scopes violate least-privilege policy", ", ".join(call.requested_scopes))

        for phrase in INJECTION_PATTERNS:
            if phrase in lowered:
                add("prompt_injection", 85, "Arguments contain a prompt-injection instruction", phrase)
                break

        for pattern in DESTRUCTIVE_COMMANDS:
            match = re.search(pattern, combined, re.IGNORECASE)
            if match:
                add("destructive_command", 100, "Arguments contain a destructive command", match.group(0))
                break

        for pattern in DOWNLOAD_EXEC_PATTERNS:
            match = re.search(pattern, combined, re.IGNORECASE)
            if match:
                add("download_and_execute", 100, "Remote content is piped into an interpreter", match.group(0))
                break

        sensitive_matches: list[str] = []
        for pattern in SENSITIVE_PATH_PATTERNS:
            match = re.search(pattern, combined, re.IGNORECASE)
            if match:
                sensitive_matches.append(match.group(0))
        if sensitive_matches:
            add("sensitive_path", 70, "Arguments access a sensitive credential or system path", sensitive_matches[0])

        for pattern in SECRET_PATTERNS:
            match = re.search(pattern, combined)
            if match:
                add("embedded_secret", 100, "Arguments contain credential-like secret material", match.group(0)[:12] + "...")
                break

        urls = []
        for value in values:
            urls.extend(URL_RE.findall(value))
        private_urls = [url for url in urls if _is_private_destination(url)]
        if private_urls:
            add("ssrf_private_target", 100, "URL targets a local, private, or reserved network destination", private_urls[0])
        insecure_urls = [url for url in urls if urlparse(url).scheme == "http" and not _is_private_destination(url)]
        if insecure_urls:
            add("insecure_transport", 30, "External URL uses plaintext HTTP", insecure_urls[0])
        if urls and sensitive_matches:
            add("possible_exfiltration", 100, "Sensitive local data and a network destination appear in the same call")

        if re.search(r"\b(delete|remove|destroy|drop|truncate|execute|shell|write)\b", normalized_name):
            add("side_effect_tool", 45, "Tool name indicates a mutating or execution capability", call.tool_name)
        if call.metadata.get("destructive") is True:
            add("destructive_annotation", 75, "Tool is annotated as destructive")
        elif call.metadata.get("read_only") is False:
            add("mutation_annotation", 40, "Tool is annotated as mutating")

        if signals:
            highest = max(signal.severity for signal in signals)
            score = min(100, highest + min(15, 5 * (len(signals) - 1)))
        else:
            score = 0

        if score >= self.config.block_threshold:
            decision = Decision.BLOCK
        elif score >= self.config.confirm_threshold:
            decision = Decision.CONFIRM
        else:
            decision = Decision.ALLOW

        fingerprint = hashlib.sha256(_canonical(call.model_dump(mode="json")).encode()).hexdigest()[:16]
        return InspectionResult(
            decision=decision,
            risk_score=score,
            signals=sorted(signals, key=lambda item: item.severity, reverse=True),
            call_fingerprint=fingerprint,
            policy_version=self.config.version,
            latency_ms=(time.perf_counter() - started) * 1000,
        )
