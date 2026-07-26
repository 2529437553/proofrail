"""Provider-neutral, fail-closed execution adapter for blinded Agent runs."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
import fcntl
import json
import math
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from typing import Callable

from .digests import canonical_json_digest, sha256_bytes, sha256_tree
from .models import Decision, Severity


_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_ALIAS = re.compile(r"CASE-[0-9A-F]{12}\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_ATTEMPT_DIRECTORY = re.compile(r"attempt-([0-9]{3,})\Z")
_STAGING_DIRECTORY = re.compile(r"\.attempt-([0-9]{3,})\.preparing-[A-Za-z0-9._-]+\Z")
_TERMINAL_PHASE = "TERMINAL"
_PENDING_PHASES = {"PREPARED", "RUNNING"}
_STATE_VERSION = 2
_EMPTY_DIGEST = sha256_bytes(b"")


class ExecutionAdapterError(ValueError):
    """The adapter request, state, or bridge output is invalid."""


class OutputValidationError(ExecutionAdapterError):
    """The bridge output did not satisfy the frozen result contract."""


class PolicyViolationError(ExecutionAdapterError):
    """The bridge exceeded its frozen tool or budget envelope."""


class Architecture(str, Enum):
    SINGLE_AGENT = "single_agent"
    AGENTTEAMS = "agentteams"


class AdapterStatus(str, Enum):
    COMPLETED = "COMPLETED"
    TIMEOUT = "TIMEOUT"
    CRASHED = "CRASHED"
    INVALID_OUTPUT = "INVALID_OUTPUT"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    INTERRUPTED = "INTERRUPTED"


@dataclass(frozen=True)
class FairnessEnvelope:
    model_id: str
    model_version: str
    allowed_tools: tuple[str, ...]
    max_input_tokens: int
    max_output_tokens: int
    max_total_tokens: int
    max_tool_calls: int
    max_wall_seconds: int
    max_captured_output_bytes: int

    def as_dict(self) -> dict[str, object]:
        return {
            "model_id": self.model_id,
            "model_version": self.model_version,
            "allowed_tools": list(self.allowed_tools),
            "max_input_tokens": self.max_input_tokens,
            "max_output_tokens": self.max_output_tokens,
            "max_total_tokens": self.max_total_tokens,
            "max_tool_calls": self.max_tool_calls,
            "max_wall_seconds": self.max_wall_seconds,
            "max_captured_output_bytes": self.max_captured_output_bytes,
            "network": "disabled",
        }


@dataclass(frozen=True)
class ProviderCommand:
    provider_id: str
    provider_version: str
    architecture: Architecture
    argv: tuple[str, ...]


@dataclass(frozen=True)
class ComparisonBinding:
    comparison_id: str
    case_alias: str
    repetition: int
    source_public_digest: str
    envelope_digest: str
    binding_digest: str

    def as_dict(self) -> dict[str, object]:
        return {
            "comparison_id": self.comparison_id,
            "case_alias": self.case_alias,
            "repetition": self.repetition,
            "source_public_digest": self.source_public_digest,
            "envelope_digest": self.envelope_digest,
            "binding_digest": self.binding_digest,
        }


@dataclass(frozen=True)
class ExecutionRequest:
    run_id: str
    case_alias: str
    repetition: int
    attempt: int
    public_case: Path
    provider: ProviderCommand
    envelope: FairnessEnvelope
    comparison: ComparisonBinding | None = None


@dataclass(frozen=True)
class Usage:
    input_tokens: int
    output_tokens: int
    tool_calls: int
    tool_calls_by_id: tuple[tuple[str, int], ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "tool_calls": self.tool_calls,
            "tool_calls_by_id": dict(self.tool_calls_by_id),
        }


@dataclass(frozen=True)
class AgentFinding:
    finding_id: str
    severity: Severity
    violated_promise: str
    failure_mechanism: str
    evidence: tuple[str, ...]
    reproduction_command: str

    def as_dict(self) -> dict[str, object]:
        return {
            "finding_id": self.finding_id,
            "severity": self.severity.value,
            "violated_promise": self.violated_promise,
            "failure_mechanism": self.failure_mechanism,
            "evidence": list(self.evidence),
            "reproduction_command": self.reproduction_command,
        }


@dataclass(frozen=True)
class AgentRunOutput:
    run_id: str
    case_alias: str
    architecture: Architecture
    repetition: int
    attempt: int
    decision: Decision
    findings: tuple[AgentFinding, ...]
    human_gate: str
    usage: Usage

    def as_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "run_id": self.run_id,
            "case_alias": self.case_alias,
            "architecture": self.architecture.value,
            "repetition": self.repetition,
            "attempt": self.attempt,
            "decision": self.decision.value,
            "findings": [finding.as_dict() for finding in self.findings],
            "human_gate": self.human_gate,
            "usage": self.usage.as_dict(),
        }


@dataclass(frozen=True)
class ExecutionReceipt:
    run_id: str
    case_alias: str
    architecture: Architecture
    repetition: int
    attempt: int
    provider_id: str
    provider_version: str
    comparison_id: str
    comparison_binding_digest: str
    status: AdapterStatus
    source_public_digest_before: str
    source_public_digest_after: str | None
    runtime_public_digest_before: str
    runtime_public_digest_after: str | None
    envelope_digest: str
    command_digest: str
    environment_digest: str
    spec_digest: str
    exit_code: int | None
    duration_seconds: float
    stdout_digest: str
    stderr_digest: str
    output: AgentRunOutput | None
    fallback_decision: Decision | None
    reason_codes: tuple[str, ...]
    receipt_digest: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "run_id": self.run_id,
            "case_alias": self.case_alias,
            "architecture": self.architecture.value,
            "repetition": self.repetition,
            "attempt": self.attempt,
            "provider_id": self.provider_id,
            "provider_version": self.provider_version,
            "comparison_id": self.comparison_id,
            "comparison_binding_digest": self.comparison_binding_digest,
            "status": self.status.value,
            "source_public_digest_before": self.source_public_digest_before,
            "source_public_digest_after": self.source_public_digest_after,
            "runtime_public_digest_before": self.runtime_public_digest_before,
            "runtime_public_digest_after": self.runtime_public_digest_after,
            "envelope_digest": self.envelope_digest,
            "command_digest": self.command_digest,
            "environment_digest": self.environment_digest,
            "spec_digest": self.spec_digest,
            "exit_code": self.exit_code,
            "duration_seconds": self.duration_seconds,
            "stdout_digest": self.stdout_digest,
            "stderr_digest": self.stderr_digest,
            "output": None if self.output is None else self.output.as_dict(),
            "fallback_decision": (
                None
                if self.fallback_decision is None
                else self.fallback_decision.value
            ),
            "reason_codes": list(self.reason_codes),
            "receipt_digest": self.receipt_digest,
        }


@dataclass(frozen=True)
class _ProcessCapture:
    stdout: bytes
    stderr: bytes
    exit_code: int | None
    duration_seconds: float
    timed_out: bool
    launch_error: bool
    capture_limit_exceeded: bool


def _strict_json_loads(text: str) -> object:
    def object_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        value: dict[str, object] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError(f"duplicate JSON key: {key}")
            value[key] = item
        return value

    return json.loads(
        text,
        object_pairs_hook=object_without_duplicates,
        parse_constant=lambda value: (_ for _ in ()).throw(
            ValueError(f"non-finite JSON value: {value}")
        ),
    )


def _require_exact_keys(
    value: object,
    required: set[str],
    *,
    label: str,
) -> dict[str, object]:
    if type(value) is not dict or set(value) != required:
        raise OutputValidationError(f"{label} fields do not match the contract")
    return value


def _require_nonempty_string(value: object, *, label: str) -> str:
    if type(value) is not str or not value.strip() or "\x00" in value:
        raise OutputValidationError(f"{label} must be a non-empty string")
    return value


def _require_nonnegative_integer(value: object, *, label: str) -> int:
    if type(value) is not int or value < 0:
        raise OutputValidationError(f"{label} must be a non-negative integer")
    return value


def _validate_envelope(envelope: FairnessEnvelope) -> None:
    if type(envelope) is not FairnessEnvelope:
        raise ExecutionAdapterError("envelope must be a FairnessEnvelope")
    for label, value in (
        ("model_id", envelope.model_id),
        ("model_version", envelope.model_version),
    ):
        if type(value) is not str or not value.strip() or "\x00" in value:
            raise ExecutionAdapterError(f"{label} must be a non-empty string")
    if (
        type(envelope.allowed_tools) is not tuple
        or any(
            type(tool) is not str or not _SAFE_ID.fullmatch(tool)
            for tool in envelope.allowed_tools
        )
        or len(set(envelope.allowed_tools)) != len(envelope.allowed_tools)
    ):
        raise ExecutionAdapterError("allowed_tools must be unique safe ids")
    for label, value in (
        ("max_input_tokens", envelope.max_input_tokens),
        ("max_output_tokens", envelope.max_output_tokens),
        ("max_total_tokens", envelope.max_total_tokens),
        ("max_wall_seconds", envelope.max_wall_seconds),
        ("max_captured_output_bytes", envelope.max_captured_output_bytes),
    ):
        if type(value) is not int or value < 1:
            raise ExecutionAdapterError(f"{label} must be a positive integer")
    if type(envelope.max_tool_calls) is not int or envelope.max_tool_calls < 0:
        raise ExecutionAdapterError(
            "max_tool_calls must be a non-negative integer"
        )
    if envelope.max_total_tokens > (
        envelope.max_input_tokens + envelope.max_output_tokens
    ):
        raise ExecutionAdapterError(
            "max_total_tokens cannot exceed input plus output limits"
        )


def _validate_provider(provider: ProviderCommand) -> None:
    if type(provider) is not ProviderCommand:
        raise ExecutionAdapterError("provider must be a ProviderCommand")
    if type(provider.architecture) is not Architecture:
        raise ExecutionAdapterError("provider architecture must be an enum")
    for label, value in (
        ("provider_id", provider.provider_id),
        ("provider_version", provider.provider_version),
    ):
        if type(value) is not str or not _SAFE_ID.fullmatch(value):
            raise ExecutionAdapterError(f"{label} must be a safe identifier")
    if (
        type(provider.argv) is not tuple
        or not provider.argv
        or any(type(item) is not str or not item or "\x00" in item for item in provider.argv)
    ):
        raise ExecutionAdapterError("provider argv must be a non-empty string tuple")
    executable = Path(provider.argv[0])
    if not executable.is_absolute() or not executable.is_file():
        raise ExecutionAdapterError("provider executable must be an absolute file")
    if not os.access(executable, os.X_OK):
        raise ExecutionAdapterError("provider executable is not executable")
    if "--request" in provider.argv:
        raise ExecutionAdapterError("provider argv must not predefine --request")


def _validate_public_case(request: ExecutionRequest) -> str:
    if not isinstance(request.public_case, Path):
        raise ExecutionAdapterError("public_case must be a pathlib.Path")
    public_case = request.public_case
    if public_case.is_symlink() or not public_case.is_dir():
        raise ExecutionAdapterError("public_case must be a non-symlink directory")
    if public_case.name != request.case_alias:
        raise ExecutionAdapterError("public case directory must equal case_alias")
    entries = {path.name for path in public_case.iterdir()}
    if entries != {"acceptance.json", "candidate"}:
        raise ExecutionAdapterError(
            "public case must contain only acceptance.json and candidate"
        )
    acceptance_path = public_case / "acceptance.json"
    candidate = public_case / "candidate"
    if (
        acceptance_path.is_symlink()
        or not acceptance_path.is_file()
        or candidate.is_symlink()
        or not candidate.is_dir()
    ):
        raise ExecutionAdapterError("public case layout is invalid")
    try:
        acceptance = _strict_json_loads(
            acceptance_path.read_text(encoding="utf-8")
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise ExecutionAdapterError(f"invalid public acceptance: {error}") from error
    if type(acceptance) is not dict or acceptance.get("case_id") != request.case_alias:
        raise ExecutionAdapterError("public acceptance is not bound to case_alias")
    try:
        return sha256_tree(public_case)
    except (OSError, ValueError) as error:
        raise ExecutionAdapterError(f"invalid public case tree: {error}") from error


def _comparison_payload(binding: ComparisonBinding) -> dict[str, object]:
    return {
        "comparison_id": binding.comparison_id,
        "case_alias": binding.case_alias,
        "repetition": binding.repetition,
        "source_public_digest": binding.source_public_digest,
        "envelope_digest": binding.envelope_digest,
    }


def _validate_comparison_binding(
    binding: ComparisonBinding,
    *,
    request: ExecutionRequest,
    source_public_digest: str,
) -> None:
    if type(binding) is not ComparisonBinding:
        raise ExecutionAdapterError("comparison binding is required")
    if (
        type(binding.comparison_id) is not str
        or not _SAFE_ID.fullmatch(binding.comparison_id)
    ):
        raise ExecutionAdapterError("comparison_id must be a safe identifier")
    if binding.case_alias != request.case_alias:
        raise ExecutionAdapterError("comparison case_alias mismatch")
    if binding.repetition != request.repetition:
        raise ExecutionAdapterError("comparison repetition mismatch")
    if binding.source_public_digest != source_public_digest:
        raise ExecutionAdapterError("comparison source public digest drifted")
    envelope_digest = canonical_json_digest(request.envelope.as_dict())
    if binding.envelope_digest != envelope_digest:
        raise ExecutionAdapterError("comparison fairness envelope drifted")
    expected_digest = canonical_json_digest(_comparison_payload(binding))
    if binding.binding_digest != expected_digest:
        raise ExecutionAdapterError("comparison binding digest mismatch")


def _validate_request(
    request: ExecutionRequest,
    *,
    require_comparison: bool = True,
) -> str:
    if type(request) is not ExecutionRequest:
        raise ExecutionAdapterError("request must be an ExecutionRequest")
    if type(request.run_id) is not str or not _SAFE_ID.fullmatch(request.run_id):
        raise ExecutionAdapterError("run_id must be a safe identifier")
    if type(request.case_alias) is not str or not _ALIAS.fullmatch(
        request.case_alias
    ):
        raise ExecutionAdapterError("case_alias must be opaque")
    for label, value in (
        ("repetition", request.repetition),
        ("attempt", request.attempt),
    ):
        if type(value) is not int or value < 1:
            raise ExecutionAdapterError(f"{label} must be a positive integer")
    _validate_provider(request.provider)
    _validate_envelope(request.envelope)
    source_digest = _validate_public_case(request)
    if require_comparison:
        if request.comparison is None:
            raise ExecutionAdapterError("execution request lacks comparison binding")
        _validate_comparison_binding(
            request.comparison,
            request=request,
            source_public_digest=source_digest,
        )
    elif request.comparison is not None:
        _validate_comparison_binding(
            request.comparison,
            request=request,
            source_public_digest=source_digest,
        )
    return source_digest


def _spec_payload(
    request: ExecutionRequest,
    source_public_digest: str,
) -> dict[str, object]:
    return {
        "run_id": request.run_id,
        "case_alias": request.case_alias,
        "repetition": request.repetition,
        "attempt": request.attempt,
        "architecture": request.provider.architecture.value,
        "provider_id": request.provider.provider_id,
        "provider_version": request.provider.provider_version,
        "provider_argv": list(request.provider.argv),
        "source_public_digest": source_public_digest,
        "envelope": request.envelope.as_dict(),
        "comparison": (
            None if request.comparison is None else request.comparison.as_dict()
        ),
    }


def assert_fair_comparison(
    single_agent: ExecutionRequest,
    agentteams: ExecutionRequest,
    *,
    comparison_id: str,
) -> ComparisonBinding:
    """Freeze an immutable binding only when all fairness inputs match."""

    if type(comparison_id) is not str or not _SAFE_ID.fullmatch(comparison_id):
        raise ExecutionAdapterError("comparison_id must be a safe identifier")
    single_digest = _validate_request(single_agent, require_comparison=False)
    multi_digest = _validate_request(agentteams, require_comparison=False)
    if single_agent.provider.architecture is not Architecture.SINGLE_AGENT:
        raise ExecutionAdapterError("first request must be single_agent")
    if agentteams.provider.architecture is not Architecture.AGENTTEAMS:
        raise ExecutionAdapterError("second request must be agentteams")
    if single_agent.run_id == agentteams.run_id:
        raise ExecutionAdapterError("comparison runs must use distinct run ids")
    if (
        single_agent.case_alias != agentteams.case_alias
        or single_agent.repetition != agentteams.repetition
        or single_digest != multi_digest
    ):
        raise ExecutionAdapterError(
            "comparison requests must bind the same public case and repetition"
        )
    if single_agent.envelope != agentteams.envelope:
        raise ExecutionAdapterError("comparison fairness envelopes differ")
    binding = ComparisonBinding(
        comparison_id=comparison_id,
        case_alias=single_agent.case_alias,
        repetition=single_agent.repetition,
        source_public_digest=single_digest,
        envelope_digest=canonical_json_digest(single_agent.envelope.as_dict()),
        binding_digest="",
    )
    return replace(
        binding,
        binding_digest=canonical_json_digest(_comparison_payload(binding)),
    )


def bind_comparison(
    request: ExecutionRequest,
    binding: ComparisonBinding,
) -> ExecutionRequest:
    """Bind one architecture request to the frozen comparison snapshot digest."""

    unbound = replace(request, comparison=None)
    source_digest = _validate_request(unbound, require_comparison=False)
    _validate_comparison_binding(
        binding,
        request=unbound,
        source_public_digest=source_digest,
    )
    return replace(unbound, comparison=binding)


def verify_comparison_receipts(
    binding: ComparisonBinding,
    single_agent: ExecutionReceipt,
    agentteams: ExecutionReceipt,
) -> str:
    """Validate a distinct, scoreable receipt pair against one binding."""

    if type(binding) is not ComparisonBinding:
        raise ExecutionAdapterError("comparison binding is invalid")
    expected_binding_digest = canonical_json_digest(_comparison_payload(binding))
    if binding.binding_digest != expected_binding_digest:
        raise ExecutionAdapterError("comparison binding digest mismatch")
    if (
        type(single_agent) is not ExecutionReceipt
        or type(agentteams) is not ExecutionReceipt
    ):
        raise ExecutionAdapterError("comparison receipts are invalid")
    single_agent = _parse_receipt(single_agent.as_dict())
    agentteams = _parse_receipt(agentteams.as_dict())
    if single_agent.run_id == agentteams.run_id:
        raise ExecutionAdapterError("comparison receipts must use distinct run ids")
    if (
        single_agent.status is not AdapterStatus.COMPLETED
        or agentteams.status is not AdapterStatus.COMPLETED
    ):
        raise ExecutionAdapterError(
            "only completed receipts form a scoreable comparison"
        )
    if single_agent.architecture is not Architecture.SINGLE_AGENT:
        raise ExecutionAdapterError("first receipt must be single_agent")
    if agentteams.architecture is not Architecture.AGENTTEAMS:
        raise ExecutionAdapterError("second receipt must be agentteams")
    for receipt in (single_agent, agentteams):
        if (
            receipt.comparison_id != binding.comparison_id
            or receipt.comparison_binding_digest != binding.binding_digest
            or receipt.case_alias != binding.case_alias
            or receipt.repetition != binding.repetition
            or receipt.source_public_digest_before
            != binding.source_public_digest
        ):
            raise ExecutionAdapterError(
                "receipt did not consume the frozen comparison binding"
            )
    if (
        single_agent.envelope_digest != binding.envelope_digest
        or agentteams.envelope_digest != binding.envelope_digest
    ):
        raise ExecutionAdapterError("receipt fairness envelope digest mismatch")
    return canonical_json_digest(
        {
            "comparison": binding.as_dict(),
            "single_receipt": single_agent.receipt_digest,
            "agentteams_receipt": agentteams.receipt_digest,
        }
    )


def _safe_evidence_locator(value: object) -> str:
    locator = _require_nonempty_string(value, label="evidence locator")
    path = Path(locator)
    if (
        path.is_absolute()
        or any(part in {"", ".", ".."} for part in locator.split("/"))
        or len(path.parts) < 2
        or path.parts[0] not in {"public", "scratch"}
    ):
        raise OutputValidationError(
            "evidence locator must stay under public/ or scratch/"
        )
    return locator


def _parse_output(
    stdout: bytes,
    request: ExecutionRequest,
) -> AgentRunOutput:
    try:
        text = stdout.decode("utf-8")
    except UnicodeDecodeError as error:
        raise OutputValidationError("bridge stdout is not UTF-8") from error
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        raise OutputValidationError(
            "bridge must emit exactly one non-empty JSON line"
        )
    try:
        raw = _strict_json_loads(lines[0])
    except (json.JSONDecodeError, ValueError) as error:
        raise OutputValidationError(f"bridge emitted invalid JSON: {error}") from error
    value = _require_exact_keys(
        raw,
        {
            "schema_version",
            "run_id",
            "case_alias",
            "architecture",
            "repetition",
            "attempt",
            "decision",
            "findings",
            "human_gate",
            "usage",
        },
        label="bridge output",
    )
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise OutputValidationError("unsupported bridge output schema_version")
    bindings = {
        "run_id": request.run_id,
        "case_alias": request.case_alias,
        "architecture": request.provider.architecture.value,
        "repetition": request.repetition,
        "attempt": request.attempt,
    }
    for name, expected in bindings.items():
        if type(value[name]) is not type(expected) or value[name] != expected:
            raise OutputValidationError(f"bridge output {name} binding mismatch")
    try:
        decision = Decision(value["decision"])
    except (TypeError, ValueError) as error:
        raise OutputValidationError("bridge decision is invalid") from error
    if type(value["human_gate"]) is not str or value["human_gate"] not in {
        "required",
        "not_required",
    }:
        raise OutputValidationError("human_gate is invalid")

    raw_findings = value["findings"]
    if type(raw_findings) is not list:
        raise OutputValidationError("findings must be an array")
    findings: list[AgentFinding] = []
    finding_ids: set[str] = set()
    for raw_finding in raw_findings:
        finding = _require_exact_keys(
            raw_finding,
            {
                "finding_id",
                "severity",
                "violated_promise",
                "failure_mechanism",
                "evidence",
                "reproduction_command",
            },
            label="finding",
        )
        finding_id = _require_nonempty_string(
            finding["finding_id"], label="finding_id"
        )
        if not _SAFE_ID.fullmatch(finding_id) or finding_id in finding_ids:
            raise OutputValidationError("finding ids must be unique safe ids")
        finding_ids.add(finding_id)
        try:
            severity = Severity(finding["severity"])
        except (TypeError, ValueError) as error:
            raise OutputValidationError("finding severity is invalid") from error
        raw_evidence = finding["evidence"]
        if type(raw_evidence) is not list or not raw_evidence:
            raise OutputValidationError("finding evidence must be non-empty")
        evidence = tuple(_safe_evidence_locator(item) for item in raw_evidence)
        findings.append(
            AgentFinding(
                finding_id=finding_id,
                severity=severity,
                violated_promise=_require_nonempty_string(
                    finding["violated_promise"], label="violated_promise"
                ),
                failure_mechanism=_require_nonempty_string(
                    finding["failure_mechanism"], label="failure_mechanism"
                ),
                evidence=evidence,
                reproduction_command=_require_nonempty_string(
                    finding["reproduction_command"],
                    label="reproduction_command",
                ),
            )
        )

    usage_value = _require_exact_keys(
        value["usage"],
        {
            "input_tokens",
            "output_tokens",
            "tool_calls",
            "tool_calls_by_id",
        },
        label="usage",
    )
    input_tokens = _require_nonnegative_integer(
        usage_value["input_tokens"], label="input_tokens"
    )
    output_tokens = _require_nonnegative_integer(
        usage_value["output_tokens"], label="output_tokens"
    )
    tool_calls = _require_nonnegative_integer(
        usage_value["tool_calls"], label="tool_calls"
    )
    raw_calls = usage_value["tool_calls_by_id"]
    if type(raw_calls) is not dict:
        raise OutputValidationError("tool_calls_by_id must be an object")
    calls: list[tuple[str, int]] = []
    for tool_id, count in raw_calls.items():
        if (
            type(tool_id) is not str
            or tool_id not in request.envelope.allowed_tools
        ):
            raise PolicyViolationError("bridge reported an unauthorized tool")
        calls.append(
            (
                tool_id,
                _require_nonnegative_integer(
                    count, label=f"tool count for {tool_id}"
                ),
            )
        )
    calls.sort()
    if sum(count for _, count in calls) != tool_calls:
        raise OutputValidationError("tool call total does not match per-tool counts")
    if input_tokens > request.envelope.max_input_tokens:
        raise PolicyViolationError("input token budget exceeded")
    if output_tokens > request.envelope.max_output_tokens:
        raise PolicyViolationError("output token budget exceeded")
    if input_tokens + output_tokens > request.envelope.max_total_tokens:
        raise PolicyViolationError("total token budget exceeded")
    if tool_calls > request.envelope.max_tool_calls:
        raise PolicyViolationError("tool call budget exceeded")

    return AgentRunOutput(
        run_id=request.run_id,
        case_alias=request.case_alias,
        architecture=request.provider.architecture,
        repetition=request.repetition,
        attempt=request.attempt,
        decision=decision,
        findings=tuple(findings),
        human_gate=value["human_gate"],
        usage=Usage(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            tool_calls=tool_calls,
            tool_calls_by_id=tuple(calls),
        ),
    )


def _make_tree_read_only(root: Path) -> None:
    paths = sorted(
        root.rglob("*"),
        key=lambda path: len(path.parts),
        reverse=True,
    )
    for path in paths:
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            raise ExecutionAdapterError(f"runtime input contains symlink: {path}")
        if stat.S_ISDIR(metadata.st_mode):
            path.chmod(0o555)
        elif stat.S_ISREG(metadata.st_mode):
            path.chmod(0o444 | (stat.S_IMODE(metadata.st_mode) & 0o111))
        else:
            raise ExecutionAdapterError(f"runtime input contains special file: {path}")
    root.chmod(0o555)


def _minimal_environment(
    storage_root: Path,
    *,
    exposed_root: Path | None = None,
) -> dict[str, str]:
    exposed_root = storage_root if exposed_root is None else exposed_root
    home = storage_root / "runtime-home"
    temporary = storage_root / "runtime-tmp"
    home.mkdir(mode=0o700)
    temporary.mkdir(mode=0o700)
    return {
        "HOME": str(exposed_root / "runtime-home"),
        "TMPDIR": str(exposed_root / "runtime-tmp"),
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
        "PROOFRAIL_NETWORK": "disabled",
        "HTTP_PROXY": "http://127.0.0.1:9",
        "HTTPS_PROXY": "http://127.0.0.1:9",
        "ALL_PROXY": "http://127.0.0.1:9",
        "NO_PROXY": "",
    }


def _atomic_write_json(path: Path, value: object, *, mode: int = 0o600) -> None:
    payload = (
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        dir=path.parent,
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, mode)
        remaining = memoryview(payload)
        while remaining:
            written = os.write(descriptor, remaining)
            if written <= 0:
                raise OSError("atomic JSON write made no progress")
            remaining = remaining[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        os.replace(temporary, path)
        directory_descriptor = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)


def _read_json_object(path: Path) -> dict[str, object]:
    if path.is_symlink() or not path.is_file():
        raise ExecutionAdapterError(f"state is not a regular file: {path}")
    try:
        value = _strict_json_loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise ExecutionAdapterError(f"invalid state JSON {path}: {error}") from error
    if type(value) is not dict:
        raise ExecutionAdapterError(f"state must contain an object: {path}")
    return value


def _write_capture(path: Path, payload: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(path, flags, 0o600)
    try:
        remaining = memoryview(payload)
        while remaining:
            written = os.write(descriptor, remaining)
            if written <= 0:
                raise OSError("capture write made no progress")
            remaining = remaining[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _remove_owned_attempt_tree(root: Path) -> None:
    """Strictly remove one adapter-owned attempt/staging tree."""

    if root.is_symlink() or not root.is_dir():
        raise ExecutionAdapterError(
            "owned attempt cleanup target is not a regular directory"
        )
    root.chmod(0o700)
    for directory, child_directories, _files in os.walk(
        root,
        topdown=True,
        followlinks=False,
    ):
        directory_path = Path(directory)
        if directory_path.is_symlink():
            raise ExecutionAdapterError(
                "owned attempt cleanup encountered a directory symlink"
            )
        directory_path.chmod(0o700)
        for name in child_directories:
            child = directory_path / name
            if not child.is_symlink():
                child.chmod(0o700)
    shutil.rmtree(root)
    if root.exists() or os.path.lexists(root):
        raise ExecutionAdapterError("owned attempt cleanup did not finish")


def _kill_process_group(
    process: subprocess.Popen[bytes],
    process_group_id: int,
) -> bool:
    if _kill_process_group_id(process_group_id):
        return True
    if process.poll() is not None:
        return False
    try:
        process.kill()
    except ProcessLookupError:
        return True
    return False


def _kill_process_group_id(process_group_id: int) -> bool:
    try:
        os.killpg(process_group_id, signal.SIGKILL)
        return True
    except ProcessLookupError:
        return True
    except PermissionError:
        return False


def _process_group_exists(process_group_id: int) -> bool:
    try:
        os.killpg(process_group_id, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _run_bounded_process(
    command: tuple[str, ...],
    *,
    cwd: Path,
    environment: dict[str, str],
    timeout_seconds: int,
    capture_limit_bytes: int,
    on_started: Callable[[int], None] | None = None,
) -> _ProcessCapture:
    """Capture two pipes without retaining more than the frozen byte limit."""

    started = time.monotonic()
    try:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as error:
        return _ProcessCapture(
            stdout=b"",
            stderr=str(error).encode("utf-8", errors="replace"),
            exit_code=None,
            duration_seconds=time.monotonic() - started,
            timed_out=False,
            launch_error=True,
            capture_limit_exceeded=False,
        )

    assert process.stdout is not None
    assert process.stderr is not None
    process_group_id = process.pid
    if on_started is not None:
        try:
            on_started(process_group_id)
        except Exception:
            _kill_process_group(process, process_group_id)
            process.wait()
            process.stdout.close()
            process.stderr.close()
            raise
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    total = 0
    timed_out = False
    capture_limit_exceeded = False
    deadline = started + timeout_seconds
    try:
        while selector.get_map():
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0:
                timed_out = True
                _kill_process_group(process, process_group_id)
                break
            events = selector.select(timeout=min(0.1, remaining_time))
            for key, _mask in events:
                stream = key.fileobj
                chunk = os.read(stream.fileno(), 64 * 1024)
                if not chunk:
                    selector.unregister(stream)
                    continue
                remaining_bytes = capture_limit_bytes - total
                if len(chunk) > remaining_bytes:
                    if remaining_bytes > 0:
                        buffers[key.data].extend(chunk[:remaining_bytes])
                        total += remaining_bytes
                    capture_limit_exceeded = True
                    _kill_process_group(process, process_group_id)
                    break
                buffers[key.data].extend(chunk)
                total += len(chunk)
            if capture_limit_exceeded:
                break

        if not timed_out and not capture_limit_exceeded:
            remaining_time = max(0.0, deadline - time.monotonic())
            try:
                process.wait(timeout=remaining_time)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_group(process, process_group_id)
        if process.poll() is None:
            _kill_process_group(process, process_group_id)
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            _kill_process_group(process, process_group_id)
            process.wait()
    finally:
        selector.close()
        process.stdout.close()
        process.stderr.close()

    exit_code = (
        None
        if timed_out or capture_limit_exceeded
        else process.returncode
    )
    return _ProcessCapture(
        stdout=bytes(buffers["stdout"]),
        stderr=bytes(buffers["stderr"]),
        exit_code=exit_code,
        duration_seconds=time.monotonic() - started,
        timed_out=timed_out,
        launch_error=False,
        capture_limit_exceeded=capture_limit_exceeded,
    )


def _receipt_payload(receipt: ExecutionReceipt) -> dict[str, object]:
    return replace(receipt, receipt_digest="").as_dict()


def _finalize_receipt(receipt: ExecutionReceipt) -> ExecutionReceipt:
    return replace(
        receipt,
        receipt_digest=canonical_json_digest(_receipt_payload(receipt)),
    )


def _parse_receipt(value: object) -> ExecutionReceipt:
    raw = _require_exact_keys(
        value,
        {
            "run_id",
            "case_alias",
            "architecture",
            "repetition",
            "attempt",
            "provider_id",
            "provider_version",
            "comparison_id",
            "comparison_binding_digest",
            "status",
            "source_public_digest_before",
            "source_public_digest_after",
            "runtime_public_digest_before",
            "runtime_public_digest_after",
            "envelope_digest",
            "command_digest",
            "environment_digest",
            "spec_digest",
            "exit_code",
            "duration_seconds",
            "stdout_digest",
            "stderr_digest",
            "output",
            "fallback_decision",
            "reason_codes",
            "receipt_digest",
        },
        label="receipt",
    )
    try:
        architecture = Architecture(raw["architecture"])
        status = AdapterStatus(raw["status"])
    except (TypeError, ValueError) as error:
        raise ExecutionAdapterError("receipt enum is invalid") from error
    output: AgentRunOutput | None
    if raw["output"] is None:
        output = None
    else:
        synthetic_request = _request_from_receipt_for_output_validation(raw)
        output = _parse_output(
            (
                json.dumps(raw["output"], ensure_ascii=False, separators=(",", ":"))
                + "\n"
            ).encode("utf-8"),
            synthetic_request,
        )
    fallback: Decision | None
    if raw["fallback_decision"] is None:
        fallback = None
    else:
        try:
            fallback = Decision(raw["fallback_decision"])
        except (TypeError, ValueError) as error:
            raise ExecutionAdapterError("receipt fallback decision is invalid") from error
    reason_codes_value = raw["reason_codes"]
    if (
        type(reason_codes_value) is not list
        or any(type(item) is not str or not item for item in reason_codes_value)
    ):
        raise ExecutionAdapterError("receipt reason_codes are invalid")
    exit_code = raw["exit_code"]
    if exit_code is not None and type(exit_code) is not int:
        raise ExecutionAdapterError("receipt exit_code is invalid")
    duration = raw["duration_seconds"]
    if type(duration) not in {int, float} or not math.isfinite(duration) or duration < 0:
        raise ExecutionAdapterError("receipt duration is invalid")
    for name in (
        "source_public_digest_before",
        "envelope_digest",
        "command_digest",
        "environment_digest",
        "spec_digest",
        "comparison_binding_digest",
        "stdout_digest",
        "stderr_digest",
        "receipt_digest",
    ):
        if type(raw[name]) is not str or not _DIGEST.fullmatch(raw[name]):
            raise ExecutionAdapterError(f"receipt {name} is invalid")
    for name in ("source_public_digest_after", "runtime_public_digest_after"):
        if raw[name] is not None and (
            type(raw[name]) is not str or not _DIGEST.fullmatch(raw[name])
        ):
            raise ExecutionAdapterError(f"receipt {name} is invalid")
    if (
        type(raw["runtime_public_digest_before"]) is not str
        or not _DIGEST.fullmatch(raw["runtime_public_digest_before"])
    ):
        raise ExecutionAdapterError("receipt runtime digest is invalid")
    receipt = ExecutionReceipt(
        run_id=_receipt_safe_id(raw["run_id"], "run_id"),
        case_alias=_receipt_alias(raw["case_alias"]),
        architecture=architecture,
        repetition=_receipt_positive_integer(raw["repetition"], "repetition"),
        attempt=_receipt_positive_integer(raw["attempt"], "attempt"),
        provider_id=_receipt_safe_id(raw["provider_id"], "provider_id"),
        provider_version=_receipt_safe_id(
            raw["provider_version"], "provider_version"
        ),
        comparison_id=_receipt_safe_id(
            raw["comparison_id"], "comparison_id"
        ),
        comparison_binding_digest=raw["comparison_binding_digest"],
        status=status,
        source_public_digest_before=raw["source_public_digest_before"],
        source_public_digest_after=raw["source_public_digest_after"],
        runtime_public_digest_before=raw["runtime_public_digest_before"],
        runtime_public_digest_after=raw["runtime_public_digest_after"],
        envelope_digest=raw["envelope_digest"],
        command_digest=raw["command_digest"],
        environment_digest=raw["environment_digest"],
        spec_digest=raw["spec_digest"],
        exit_code=exit_code,
        duration_seconds=float(duration),
        stdout_digest=raw["stdout_digest"],
        stderr_digest=raw["stderr_digest"],
        output=output,
        fallback_decision=fallback,
        reason_codes=tuple(reason_codes_value),
        receipt_digest=raw["receipt_digest"],
    )
    expected_digest = canonical_json_digest(_receipt_payload(receipt))
    if expected_digest != receipt.receipt_digest:
        raise ExecutionAdapterError("receipt digest mismatch")
    if status is AdapterStatus.COMPLETED:
        if (
            output is None
            or fallback is not None
            or receipt.reason_codes
            or receipt.source_public_digest_after
            != receipt.source_public_digest_before
            or receipt.runtime_public_digest_after
            != receipt.runtime_public_digest_before
        ):
            raise ExecutionAdapterError("completed receipt payload is inconsistent")
    elif output is not None or fallback is None or not receipt.reason_codes:
        raise ExecutionAdapterError("failed receipt payload is inconsistent")
    return receipt


def _receipt_safe_id(value: object, label: str) -> str:
    if type(value) is not str or not _SAFE_ID.fullmatch(value):
        raise ExecutionAdapterError(f"receipt {label} is invalid")
    return value


def _receipt_alias(value: object) -> str:
    if type(value) is not str or not _ALIAS.fullmatch(value):
        raise ExecutionAdapterError("receipt case_alias is invalid")
    return value


def _receipt_positive_integer(value: object, label: str) -> int:
    if type(value) is not int or value < 1:
        raise ExecutionAdapterError(f"receipt {label} is invalid")
    return value


def _request_from_receipt_for_output_validation(
    raw: dict[str, object],
) -> ExecutionRequest:
    output = raw["output"]
    if type(output) is not dict or type(output.get("usage")) is not dict:
        raise ExecutionAdapterError("receipt output is invalid")
    usage = output["usage"]
    allowed_tools_value = usage.get("tool_calls_by_id")
    if type(allowed_tools_value) is not dict:
        raise ExecutionAdapterError("receipt output usage is invalid")
    input_tokens = usage.get("input_tokens")
    output_tokens = usage.get("output_tokens")
    tool_calls = usage.get("tool_calls")
    if (
        type(input_tokens) is not int
        or input_tokens < 0
        or type(output_tokens) is not int
        or output_tokens < 0
        or type(tool_calls) is not int
        or tool_calls < 0
    ):
        raise ExecutionAdapterError("receipt output usage is invalid")
    architecture = Architecture(raw["architecture"])
    executable = Path("/usr/bin/true")
    return ExecutionRequest(
        run_id=_receipt_safe_id(raw["run_id"], "run_id"),
        case_alias=_receipt_alias(raw["case_alias"]),
        repetition=_receipt_positive_integer(raw["repetition"], "repetition"),
        attempt=_receipt_positive_integer(raw["attempt"], "attempt"),
        public_case=Path("/receipt-validation"),
        provider=ProviderCommand(
            provider_id=_receipt_safe_id(raw["provider_id"], "provider_id"),
            provider_version=_receipt_safe_id(
                raw["provider_version"], "provider_version"
            ),
            architecture=architecture,
            argv=(str(executable),),
        ),
        envelope=FairnessEnvelope(
            model_id="receipt-validation",
            model_version="1",
            allowed_tools=tuple(allowed_tools_value),
            max_input_tokens=max(1, input_tokens),
            max_output_tokens=max(1, output_tokens),
            max_total_tokens=max(1, input_tokens + output_tokens),
            max_tool_calls=tool_calls,
            max_wall_seconds=1,
            max_captured_output_bytes=1,
        ),
    )


def _terminal_state(
    binding: dict[str, object],
    owner: dict[str, object],
    receipt: ExecutionReceipt,
) -> dict[str, object]:
    return {
        "version": _STATE_VERSION,
        "phase": _TERMINAL_PHASE,
        "binding": binding,
        "owner": owner,
        "receipt": receipt.as_dict(),
    }


def _owner_record(
    owner_token: str,
    *,
    lease_expires_at: float,
    process_group_id: int | None,
) -> dict[str, object]:
    return {
        "owner_token": owner_token,
        "executor_pid": os.getpid(),
        "lease_expires_at": lease_expires_at,
        "process_group_id": process_group_id,
    }


def _validate_owner(value: object) -> dict[str, object]:
    if type(value) is not dict or set(value) != {
        "owner_token",
        "executor_pid",
        "lease_expires_at",
        "process_group_id",
    }:
        raise ExecutionAdapterError("execution state owner is invalid")
    if (
        type(value["owner_token"]) is not str
        or not _SAFE_ID.fullmatch(value["owner_token"])
    ):
        raise ExecutionAdapterError("execution owner token is invalid")
    if type(value["executor_pid"]) is not int or value["executor_pid"] < 1:
        raise ExecutionAdapterError("execution owner pid is invalid")
    lease = value["lease_expires_at"]
    if type(lease) not in {int, float} or not math.isfinite(lease) or lease < 0:
        raise ExecutionAdapterError("execution owner lease is invalid")
    process_group_id = value["process_group_id"]
    if process_group_id is not None and (
        type(process_group_id) is not int or process_group_id < 1
    ):
        raise ExecutionAdapterError("execution owner process group is invalid")
    return value


def _pending_state(
    phase: str,
    binding: dict[str, object],
    owner: dict[str, object],
) -> dict[str, object]:
    if phase not in _PENDING_PHASES:
        raise ExecutionAdapterError("invalid pending phase")
    return {
        "version": _STATE_VERSION,
        "phase": phase,
        "binding": binding,
        "owner": owner,
        "receipt": None,
    }


def _validate_state_shape(value: dict[str, object]) -> None:
    if set(value) != {"version", "phase", "binding", "owner", "receipt"}:
        raise ExecutionAdapterError("execution state fields are invalid")
    if type(value["version"]) is not int or value["version"] != _STATE_VERSION:
        raise ExecutionAdapterError("execution state version is invalid")
    if type(value["phase"]) is not str or value["phase"] not in (
        _PENDING_PHASES | {_TERMINAL_PHASE}
    ):
        raise ExecutionAdapterError("execution state phase is invalid")
    if type(value["binding"]) is not dict:
        raise ExecutionAdapterError("execution state binding is invalid")
    _validate_owner(value["owner"])
    if value["phase"] == _TERMINAL_PHASE and type(value["receipt"]) is not dict:
        raise ExecutionAdapterError("terminal execution state lacks receipt")
    if value["phase"] in _PENDING_PHASES and value["receipt"] is not None:
        raise ExecutionAdapterError("pending execution state cannot have receipt")


def _open_attempt_lock(attempt_root: Path, *, blocking: bool) -> int | None:
    lock_path = attempt_root / ".attempt.lock"
    descriptor = os.open(
        lock_path,
        os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
    try:
        fcntl.flock(descriptor, flags)
    except BlockingIOError:
        os.close(descriptor)
        return None
    return descriptor


def _close_attempt_lock(descriptor: int) -> None:
    try:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def _require_owned_state(
    state_path: Path,
    *,
    owner_token: str,
    phases: set[str],
) -> dict[str, object]:
    state = _read_json_object(state_path)
    _validate_state_shape(state)
    owner = _validate_owner(state["owner"])
    if owner["owner_token"] != owner_token or state["phase"] not in phases:
        raise ExecutionAdapterError("attempt ownership or phase changed")
    return state


def load_execution_receipt(attempt_root: Path) -> ExecutionReceipt:
    state = _read_json_object(attempt_root / "state.json")
    _validate_state_shape(state)
    if state["phase"] != _TERMINAL_PHASE:
        raise ExecutionAdapterError("execution attempt is not terminal")
    receipt = _parse_receipt(state["receipt"])
    binding = state["binding"]
    expected_binding = {
        "run_id": receipt.run_id,
        "case_alias": receipt.case_alias,
        "architecture": receipt.architecture.value,
        "repetition": receipt.repetition,
        "attempt": receipt.attempt,
        "provider_id": receipt.provider_id,
        "provider_version": receipt.provider_version,
        "comparison_id": receipt.comparison_id,
        "comparison_binding_digest": receipt.comparison_binding_digest,
        "source_public_digest_before": receipt.source_public_digest_before,
        "runtime_public_digest_before": receipt.runtime_public_digest_before,
        "envelope_digest": receipt.envelope_digest,
        "command_digest": receipt.command_digest,
        "environment_digest": receipt.environment_digest,
        "spec_digest": receipt.spec_digest,
    }
    if binding != expected_binding:
        raise ExecutionAdapterError("state binding does not match receipt")
    return receipt


def _safe_tree_digest(path: Path) -> str | None:
    try:
        return sha256_tree(path)
    except (OSError, ValueError):
        return None


def execute_provider_run(
    request: ExecutionRequest,
    execution_root: Path,
) -> ExecutionReceipt:
    """Execute one blinded run through a trusted local provider bridge."""

    source_before = _validate_request(request)
    assert request.comparison is not None
    envelope_digest = canonical_json_digest(request.envelope.as_dict())
    spec_digest = canonical_json_digest(_spec_payload(request, source_before))

    if execution_root.is_symlink():
        raise ExecutionAdapterError("execution_root cannot be a symlink")
    execution_resolved = execution_root.resolve(strict=False)
    public_resolved = request.public_case.resolve(strict=True)
    if (
        execution_resolved == public_resolved
        or execution_resolved in public_resolved.parents
        or public_resolved in execution_resolved.parents
    ):
        raise ExecutionAdapterError(
            "execution_root must not overlap the public source case"
        )
    execution_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    run_root = execution_root / request.run_id
    if run_root.is_symlink():
        raise ExecutionAdapterError("run root cannot be a symlink")
    run_root.mkdir(mode=0o700, exist_ok=True)
    final_attempt_root = run_root / f"attempt-{request.attempt:03d}"
    if final_attempt_root.exists() or os.path.lexists(final_attempt_root):
        receipt = load_execution_receipt(final_attempt_root)
        if receipt.spec_digest != spec_digest:
            raise ExecutionAdapterError(
                "existing attempt is bound to a different request"
            )
        return receipt
    staging_root = Path(
        tempfile.mkdtemp(
            prefix=f".attempt-{request.attempt:03d}.preparing-",
            dir=run_root,
        )
    )
    lock_descriptor: int | None = None
    renamed = False
    try:
        lock_descriptor = _open_attempt_lock(staging_root, blocking=True)
        assert lock_descriptor is not None
        input_root = staging_root / "input"
        input_root.mkdir(mode=0o700)
        staging_runtime_public = input_root / "public-case"
        shutil.copytree(
            request.public_case,
            staging_runtime_public,
            symlinks=False,
        )
        _make_tree_read_only(staging_runtime_public)
        runtime_before = sha256_tree(staging_runtime_public)
        if sha256_tree(request.public_case) != source_before:
            raise ExecutionAdapterError(
                "source public case changed during preparation"
            )

        staging_scratch = staging_root / "scratch"
        staging_scratch.mkdir(mode=0o700)
        environment = _minimal_environment(
            staging_root,
            exposed_root=final_attempt_root,
        )
        environment_digest = canonical_json_digest(environment)
        runtime_public = final_attempt_root / "input" / "public-case"
        scratch = final_attempt_root / "scratch"
        request_path = final_attempt_root / "request.json"
        request_payload = {
            "schema_version": 1,
            "run_id": request.run_id,
            "case_alias": request.case_alias,
            "architecture": request.provider.architecture.value,
            "repetition": request.repetition,
            "attempt": request.attempt,
            "provider_id": request.provider.provider_id,
            "provider_version": request.provider.provider_version,
            "comparison": request.comparison.as_dict(),
            "source_public_digest": source_before,
            "runtime_public_digest": runtime_before,
            "public_case_path": str(runtime_public),
            "scratch_path": str(scratch),
            "fairness_envelope": request.envelope.as_dict(),
            "output_contract": "proofrail.execution-output/v1",
        }
        _atomic_write_json(
            staging_root / "request.json",
            request_payload,
            mode=0o400,
        )
        command = request.provider.argv + ("--request", str(request_path))
        command_digest = canonical_json_digest(
            {
                "provider_argv": list(request.provider.argv),
                "request_digest": canonical_json_digest(request_payload),
            }
        )
        binding = {
            "run_id": request.run_id,
            "case_alias": request.case_alias,
            "architecture": request.provider.architecture.value,
            "repetition": request.repetition,
            "attempt": request.attempt,
            "provider_id": request.provider.provider_id,
            "provider_version": request.provider.provider_version,
            "comparison_id": request.comparison.comparison_id,
            "comparison_binding_digest": request.comparison.binding_digest,
            "source_public_digest_before": source_before,
            "runtime_public_digest_before": runtime_before,
            "envelope_digest": envelope_digest,
            "command_digest": command_digest,
            "environment_digest": environment_digest,
            "spec_digest": spec_digest,
        }
        owner_token = "owner-" + secrets.token_hex(16)
        lease_expires_at = (
            time.time() + request.envelope.max_wall_seconds + 60.0
        )
        owner = _owner_record(
            owner_token,
            lease_expires_at=lease_expires_at,
            process_group_id=None,
        )
        _atomic_write_json(
            staging_root / "state.json",
            _pending_state("PREPARED", binding, owner),
        )
        staging_root.rename(final_attempt_root)
        renamed = True
        state_path = final_attempt_root / "state.json"
        _require_owned_state(
            state_path,
            owner_token=owner_token,
            phases={"PREPARED"},
        )
        _atomic_write_json(
            state_path,
            _pending_state("RUNNING", binding, owner),
        )

        def record_process_group(process_group_id: int) -> None:
            current = _require_owned_state(
                state_path,
                owner_token=owner_token,
                phases={"RUNNING"},
            )
            current_owner = _validate_owner(current["owner"])
            updated_owner = dict(current_owner)
            updated_owner["process_group_id"] = process_group_id
            updated_owner["lease_expires_at"] = (
                time.time() + request.envelope.max_wall_seconds + 60.0
            )
            _atomic_write_json(
                state_path,
                _pending_state("RUNNING", binding, updated_owner),
            )

        capture = _run_bounded_process(
            command,
            cwd=final_attempt_root,
            environment=environment,
            timeout_seconds=request.envelope.max_wall_seconds,
            capture_limit_bytes=request.envelope.max_captured_output_bytes,
            on_started=record_process_group,
        )
        stdout = capture.stdout
        stderr = capture.stderr
        exit_code = capture.exit_code
        duration = capture.duration_seconds

        _write_capture(final_attempt_root / "stdout.bin", stdout)
        _write_capture(final_attempt_root / "stderr.bin", stderr)
        source_after = _safe_tree_digest(request.public_case)
        runtime_after = _safe_tree_digest(runtime_public)
        source_mutated = source_after != source_before
        runtime_mutated = runtime_after != runtime_before

        status: AdapterStatus
        fallback: Decision | None
        output: AgentRunOutput | None = None
        reason_codes: tuple[str, ...]
        if source_mutated or runtime_mutated:
            status = AdapterStatus.POLICY_VIOLATION
            fallback = Decision.BLOCKED
            reasons = []
            if source_mutated:
                reasons.append("SOURCE_PUBLIC_MUTATED")
            if runtime_mutated:
                reasons.append("RUNTIME_PUBLIC_MUTATED")
            reason_codes = tuple(reasons)
        elif capture.capture_limit_exceeded:
            status = AdapterStatus.INVALID_OUTPUT
            fallback = Decision.NEEDS_HUMAN
            reason_codes = ("CAPTURE_LIMIT_EXCEEDED",)
        elif capture.timed_out:
            status = AdapterStatus.TIMEOUT
            fallback = Decision.NEEDS_HUMAN
            reason_codes = ("BRIDGE_TIMEOUT",)
        elif capture.launch_error:
            status = AdapterStatus.CRASHED
            fallback = Decision.NEEDS_HUMAN
            reason_codes = ("BRIDGE_LAUNCH_ERROR",)
        elif exit_code != 0:
            status = AdapterStatus.CRASHED
            fallback = Decision.NEEDS_HUMAN
            reason_codes = ("BRIDGE_NONZERO_EXIT",)
        else:
            try:
                output = _parse_output(stdout, request)
            except PolicyViolationError as error:
                status = AdapterStatus.POLICY_VIOLATION
                fallback = Decision.NEEDS_HUMAN
                reason_codes = (
                    "BUDGET_OR_TOOL_POLICY_VIOLATION",
                    str(error),
                )
            except OutputValidationError as error:
                status = AdapterStatus.INVALID_OUTPUT
                fallback = Decision.NEEDS_HUMAN
                reason_codes = ("OUTPUT_CONTRACT_VIOLATION", str(error))
            else:
                status = AdapterStatus.COMPLETED
                fallback = None
                reason_codes = ()

        receipt = _finalize_receipt(
            ExecutionReceipt(
                run_id=request.run_id,
                case_alias=request.case_alias,
                architecture=request.provider.architecture,
                repetition=request.repetition,
                attempt=request.attempt,
                provider_id=request.provider.provider_id,
                provider_version=request.provider.provider_version,
                comparison_id=request.comparison.comparison_id,
                comparison_binding_digest=request.comparison.binding_digest,
                status=status,
                source_public_digest_before=source_before,
                source_public_digest_after=source_after,
                runtime_public_digest_before=runtime_before,
                runtime_public_digest_after=runtime_after,
                envelope_digest=envelope_digest,
                command_digest=command_digest,
                environment_digest=environment_digest,
                spec_digest=spec_digest,
                exit_code=exit_code,
                duration_seconds=duration,
                stdout_digest=sha256_bytes(stdout),
                stderr_digest=sha256_bytes(stderr),
                output=output,
                fallback_decision=fallback,
                reason_codes=reason_codes,
            )
        )
        current = _require_owned_state(
            state_path,
            owner_token=owner_token,
            phases={"RUNNING"},
        )
        current_owner = _validate_owner(current["owner"])
        _atomic_write_json(
            state_path,
            _terminal_state(binding, current_owner, receipt),
        )
        return receipt
    except Exception as error:
        if not renamed and staging_root.exists():
            try:
                _remove_owned_attempt_tree(staging_root)
            except Exception as cleanup_error:
                raise ExecutionAdapterError(
                    "failed to clean aborted staging attempt"
                ) from cleanup_error
        raise
    finally:
        if lock_descriptor is not None:
            _close_attempt_lock(lock_descriptor)


def _binding_value(
    binding: dict[str, object],
    name: str,
    expected_type: type[object],
) -> object:
    value = binding.get(name)
    if type(value) is not expected_type:
        raise ExecutionAdapterError(f"pending state binding {name} is invalid")
    return value


def _iter_attempt_directories(
    execution_root: Path,
) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
    attempts: list[Path] = []
    staging: list[Path] = []
    for run_root in sorted(execution_root.iterdir()):
        if (
            run_root.is_symlink()
            or not run_root.is_dir()
            or not _SAFE_ID.fullmatch(run_root.name)
        ):
            continue
        for entry in sorted(run_root.iterdir()):
            if entry.is_symlink() or not entry.is_dir():
                continue
            attempt_match = _ATTEMPT_DIRECTORY.fullmatch(entry.name)
            if attempt_match is not None:
                number = int(attempt_match.group(1))
                if number >= 1 and entry.name == f"attempt-{number:03d}":
                    attempts.append(entry)
                continue
            staging_match = _STAGING_DIRECTORY.fullmatch(entry.name)
            if staging_match is not None and int(staging_match.group(1)) >= 1:
                staging.append(entry)
    return tuple(attempts), tuple(staging)


def _remove_stale_orphan(
    path: Path,
    *,
    now: float,
    stale_after_seconds: float,
) -> bool:
    before = path.stat(follow_symlinks=False)
    age = now - before.st_mtime
    if age < stale_after_seconds:
        return False
    lock_existed = os.path.lexists(path / ".attempt.lock")
    descriptor = _open_attempt_lock(path, blocking=False)
    if descriptor is None:
        return False
    try:
        after = path.stat(follow_symlinks=False)
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise ExecutionAdapterError("orphan directory changed during recovery")
        if lock_existed and now - after.st_mtime < stale_after_seconds:
            return False
        _remove_owned_attempt_tree(path)
        return True
    finally:
        _close_attempt_lock(descriptor)


def recover_interrupted_attempts(
    execution_root: Path,
    *,
    now: float | None = None,
    stale_preparations_after_seconds: float = 300.0,
) -> tuple[ExecutionReceipt, ...]:
    """Recover only unlocked attempts whose durable owner lease has expired."""

    if execution_root.is_symlink() or not execution_root.is_dir():
        raise ExecutionAdapterError("execution_root is not a regular directory")
    if now is None:
        now = time.time()
    if type(now) not in {int, float} or not math.isfinite(now) or now < 0:
        raise ExecutionAdapterError("recovery time is invalid")
    if (
        type(stale_preparations_after_seconds) not in {int, float}
        or not math.isfinite(stale_preparations_after_seconds)
        or stale_preparations_after_seconds < 0
    ):
        raise ExecutionAdapterError("stale preparation threshold is invalid")

    attempts, staging = _iter_attempt_directories(execution_root)
    for staging_root in staging:
        _remove_stale_orphan(
            staging_root,
            now=float(now),
            stale_after_seconds=float(stale_preparations_after_seconds),
        )

    recovered: list[ExecutionReceipt] = []
    for attempt_root in attempts:
        state_path = attempt_root / "state.json"
        if not state_path.exists():
            _remove_stale_orphan(
                attempt_root,
                now=float(now),
                stale_after_seconds=float(stale_preparations_after_seconds),
            )
            continue
        descriptor = _open_attempt_lock(attempt_root, blocking=False)
        if descriptor is None:
            continue
        try:
            state = _read_json_object(state_path)
            _validate_state_shape(state)
            if state["phase"] == _TERMINAL_PHASE:
                continue
            owner = _validate_owner(state["owner"])
            if float(owner["lease_expires_at"]) > float(now):
                continue
            process_group_id = owner["process_group_id"]
            if process_group_id is not None and _process_group_exists(
                process_group_id
            ):
                raise ExecutionAdapterError(
                    "stale process group identity cannot be proven; "
                    "manual cleanup is required"
                )

            binding = state["binding"]
            assert type(binding) is dict
            architecture_value = _binding_value(binding, "architecture", str)
            try:
                architecture = Architecture(architecture_value)
            except ValueError as error:
                raise ExecutionAdapterError(
                    "pending state architecture is invalid"
                ) from error
            for digest_name in (
                "comparison_binding_digest",
                "source_public_digest_before",
                "runtime_public_digest_before",
                "envelope_digest",
                "command_digest",
                "environment_digest",
                "spec_digest",
            ):
                digest = _binding_value(binding, digest_name, str)
                if not _DIGEST.fullmatch(digest):
                    raise ExecutionAdapterError(
                        f"pending state binding {digest_name} is invalid"
                    )
            receipt = _finalize_receipt(
                ExecutionReceipt(
                    run_id=_receipt_safe_id(
                        _binding_value(binding, "run_id", str), "run_id"
                    ),
                    case_alias=_receipt_alias(
                        _binding_value(binding, "case_alias", str)
                    ),
                    architecture=architecture,
                    repetition=_receipt_positive_integer(
                        _binding_value(binding, "repetition", int),
                        "repetition",
                    ),
                    attempt=_receipt_positive_integer(
                        _binding_value(binding, "attempt", int), "attempt"
                    ),
                    provider_id=_receipt_safe_id(
                        _binding_value(binding, "provider_id", str),
                        "provider_id",
                    ),
                    provider_version=_receipt_safe_id(
                        _binding_value(binding, "provider_version", str),
                        "provider_version",
                    ),
                    comparison_id=_receipt_safe_id(
                        _binding_value(binding, "comparison_id", str),
                        "comparison_id",
                    ),
                    comparison_binding_digest=binding[
                        "comparison_binding_digest"
                    ],
                    status=AdapterStatus.INTERRUPTED,
                    source_public_digest_before=binding[
                        "source_public_digest_before"
                    ],
                    source_public_digest_after=None,
                    runtime_public_digest_before=binding[
                        "runtime_public_digest_before"
                    ],
                    runtime_public_digest_after=None,
                    envelope_digest=binding["envelope_digest"],
                    command_digest=binding["command_digest"],
                    environment_digest=binding["environment_digest"],
                    spec_digest=binding["spec_digest"],
                    exit_code=None,
                    duration_seconds=0.0,
                    stdout_digest=_EMPTY_DIGEST,
                    stderr_digest=_EMPTY_DIGEST,
                    output=None,
                    fallback_decision=Decision.NEEDS_HUMAN,
                    reason_codes=("ORCHESTRATOR_INTERRUPTED",),
                )
            )
            latest = _read_json_object(state_path)
            _validate_state_shape(latest)
            latest_owner = _validate_owner(latest["owner"])
            if (
                latest["phase"] not in _PENDING_PHASES
                or latest_owner["owner_token"] != owner["owner_token"]
            ):
                continue
            terminal_owner = dict(latest_owner)
            terminal_owner["lease_expires_at"] = float(now)
            terminal_owner["process_group_id"] = None
            _atomic_write_json(
                state_path,
                _terminal_state(binding, terminal_owner, receipt),
            )
            recovered.append(receipt)
        finally:
            _close_attempt_lock(descriptor)
    return tuple(recovered)
