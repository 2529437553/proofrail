"""Typed records used by the deterministic ProofRail gate."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping


class Decision(str, Enum):
    BLOCKED = "BLOCKED"
    NEEDS_HUMAN = "NEEDS_HUMAN"
    READY_FOR_HUMAN_APPROVAL = "READY_FOR_HUMAN_APPROVAL"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Role(str, Enum):
    CONTRACT = "contract"
    WHITEBOX = "whitebox"
    JOURNEY = "journey"
    CHALLENGER = "challenger"
    MANAGER = "manager"
    GATE = "gate"


class BranchStatus(str, Enum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    ENVIRONMENT_ERROR = "environment_error"


class EvidenceOutcome(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"


class FindingStatus(str, Enum):
    OPEN = "open"
    FIXED = "fixed"
    REVERIFIED = "reverified"


class ChallengeStatus(str, Enum):
    OPEN = "open"
    RESOLVED = "resolved"
    NEEDS_HUMAN = "needs_human"


class ExecutionStatus(str, Enum):
    EXECUTED = "EXECUTED"
    TOOL_ERROR = "TOOL_ERROR"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"


class ComparatorOperator(str, Enum):
    EQUALS = "equals"
    INTEGER_LTE = "integer_lte"
    INTEGER_GTE = "integer_gte"


class MeasurementType(str, Enum):
    BOOLEAN = "boolean"
    INTEGER = "integer"
    STRING = "string"
    DIGEST = "digest"


@dataclass(frozen=True)
class EvidenceRequirement:
    verifier: Role
    kinds: tuple[str, ...]
    probe_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class InputBinding:
    name: str
    content_digest: str


@dataclass(frozen=True)
class ComparatorSpec:
    measurement_name: str
    operator: ComparatorOperator
    expected_type: MeasurementType
    expected_value: str | int | bool


@dataclass(frozen=True)
class ProbeSpec:
    probe_id: str
    criterion_id: str
    verifier_role: Role
    evidence_kind: str
    runner_id: str
    runner_version: str
    runner_binary_digest: str
    argv: tuple[str, ...]
    cwd_rel: str
    timeout_seconds: int
    environment_policy_digest: str
    input_bindings: tuple[InputBinding, ...]
    comparator: ComparatorSpec
    required_artifact_kinds: tuple[str, ...]


@dataclass(frozen=True)
class Criterion:
    criterion_id: str
    statement: str
    severity_on_fail: Severity
    evidence_requirements: tuple[EvidenceRequirement, ...]
    mandatory: bool = True


@dataclass(frozen=True)
class Contract:
    contract_id: str
    contract_digest: str
    approved: bool
    criteria: tuple[Criterion, ...]
    probes: tuple[ProbeSpec, ...] = ()
    unresolved_ambiguities: tuple[str, ...] = ()


@dataclass(frozen=True)
class ContractApproval:
    authority_id: str
    contract_id: str
    contract_digest: str
    approved_at: str
    nonce: str
    approval_mac: str


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str
    role: Role
    output_prefix: str


@dataclass(frozen=True)
class TeamManifest:
    manager_id: str
    agents: tuple[AgentIdentity, ...]


@dataclass(frozen=True)
class Run:
    run_id: str
    contract_id: str
    contract_digest: str
    candidate_id: str
    candidate_digest: str
    team_manifest_digest: str
    run_nonce: str
    branch_attempt: int
    environment_digest: str


@dataclass(frozen=True)
class EvidenceAssertion:
    assertion_id: str
    passed: bool
    expected: str
    observed: str


@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    run_id: str
    run_nonce: str
    branch_attempt: int
    environment_digest: str
    producer_agent: str
    producer_role: Role
    contract_digest: str
    candidate_digest: str
    criterion_ids: tuple[str, ...]
    kind: str
    probe_id: str
    probe_spec_digest: str
    runner_id: str
    runner_binary_digest: str
    invocation_digest: str
    execution_status: ExecutionStatus
    measurement_name: str
    measurement_value: str | int | bool
    outcome: EvidenceOutcome
    assertions: tuple[EvidenceAssertion, ...]
    locator: str
    content_digest: str
    capture_method: str
    tool_version: str
    replay: str
    runner_receipt_mac: str
    complete: bool = True


@dataclass(frozen=True)
class Finding:
    finding_id: str
    criterion_id: str
    candidate_digest: str
    run_nonce: str
    severity: Severity
    claim: str
    expected: str
    actual: str
    evidence_refs: tuple[str, ...]
    reproduction: str
    status: FindingStatus = FindingStatus.OPEN
    reverification_evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class Challenge:
    challenge_id: str
    run_id: str
    run_nonce: str
    candidate_digest: str
    creator_agent: str
    target_refs: tuple[str, ...]
    reason: str
    required_probe: str
    status: ChallengeStatus
    resolution_evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class RecordBinding:
    record_id: str
    record_digest: str


@dataclass(frozen=True)
class OutputManifest:
    manifest_id: str
    run_id: str
    run_nonce: str
    contract_digest: str
    candidate_digest: str
    agent_id: str
    role: Role
    branch_attempt: int
    environment_digest: str
    status: BranchStatus
    evidence_bindings: tuple[RecordBinding, ...]
    finding_bindings: tuple[RecordBinding, ...]
    challenge_bindings: tuple[RecordBinding, ...]
    input_manifest_digests: tuple[str, ...]
    manifest_digest: str
    manifest_mac: str


@dataclass(frozen=True)
class GateResult:
    outcome: Decision
    reason_codes: tuple[str, ...]
    gate_id: str = ""
    run_id: str = ""
    run_nonce: str = ""
    contract_digest: str = ""
    candidate_digest: str = ""
    evidence_digest: str = ""
    output_manifest_digests: tuple[str, ...] = ()
    blocking_findings: tuple[str, ...] = ()
    missing_criteria: tuple[str, ...] = ()
    invalid_evidence: tuple[str, ...] = ()
    result_digest: str = ""
    result_mac: str = ""

    def as_dict(self) -> Mapping[str, object]:
        return {
            "outcome": self.outcome.value,
            "reason_codes": list(self.reason_codes),
            "gate_id": self.gate_id,
            "run_id": self.run_id,
            "run_nonce": self.run_nonce,
            "contract_digest": self.contract_digest,
            "candidate_digest": self.candidate_digest,
            "evidence_digest": self.evidence_digest,
            "output_manifest_digests": list(self.output_manifest_digests),
            "blocking_findings": list(self.blocking_findings),
            "missing_criteria": list(self.missing_criteria),
            "invalid_evidence": list(self.invalid_evidence),
            "result_digest": self.result_digest,
            "result_mac": self.result_mac,
        }
