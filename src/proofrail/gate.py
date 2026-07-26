"""Deterministic, fail-closed ProofRail evidence gate."""

from __future__ import annotations

from collections import defaultdict
from hashlib import sha256
from pathlib import Path, PurePosixPath
import re
from typing import Iterable, Mapping

from .bindings import (
    compute_contract_digest,
    compute_record_digest,
    compute_team_manifest_digest,
    verify_contract_approval,
    verify_output_manifest,
)
from .digests import resolve_evidence_locator, sha256_file, sha256_tree
from .ledger import verify_event_actor, verify_event_chain
from .models import (
    AgentIdentity,
    BranchStatus,
    Challenge,
    ChallengeStatus,
    ComparatorOperator,
    Contract,
    ContractApproval,
    Decision,
    Evidence,
    EvidenceOutcome,
    ExecutionStatus,
    Finding,
    FindingStatus,
    GateResult,
    MeasurementType,
    OutputManifest,
    ProbeSpec,
    Role,
    Run,
    Severity,
    TeamManifest,
)
from .receipts import (
    comparator_passes,
    compute_invocation_digest,
    compute_probe_spec_digest,
    verify_runner_receipt,
)
from .run_registry import RunNonceRegistry
from .runtime_validation import conforms_to_dataclass
from .snapshot import SnapshotError, verify_sealed_snapshot
from .results import sign_gate_result


REQUIRED_TEAM_ROLES = {
    Role.MANAGER,
    Role.CONTRACT,
    Role.WHITEBOX,
    Role.JOURNEY,
    Role.CHALLENGER,
}
OUTPUT_ROLES = {Role.WHITEBOX, Role.JOURNEY, Role.CHALLENGER}
VERIFIER_ROLES = {Role.WHITEBOX, Role.JOURNEY}
ALLOWED_EVIDENCE_KINDS = {
    "command_log",
    "file",
    "http_trace",
    "journey_step",
    "scan_report",
    "screenshot",
    "state_snapshot",
}
ALLOWED_EVENT_TYPES = {
    "candidate_sealed",
    "whitebox_completed",
    "journey_completed",
    "challenge_completed",
    "environment_error",
}
SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SHA256_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
HMAC_SHA256 = re.compile(r"^hmac-sha256:[0-9a-f]{64}$")
SEVERITY_RANK = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _nonempty(value: str) -> bool:
    return bool(value.strip())


def _safe_id(value: str) -> bool:
    return bool(SAFE_ID.fullmatch(value))


def _digest(value: str) -> bool:
    return bool(SHA256_DIGEST.fullmatch(value))


def _hmac_digest(value: str) -> bool:
    return bool(HMAC_SHA256.fullmatch(value))


def _runtime_schema_reasons(
    *,
    run: object,
    contract: object,
    contract_approval: object,
    team_manifest: object,
    output_manifests: tuple[object, ...],
    evidence: tuple[object, ...],
    findings: tuple[object, ...],
    challenges: tuple[object, ...],
    events: tuple[object, ...],
) -> set[str]:
    """Validate Python runtime types before enum/digest logic is evaluated."""

    reasons: set[str] = set()
    scalar_records = (
        (run, Run, "RUN_RUNTIME_SCHEMA_INVALID"),
        (contract, Contract, "CONTRACT_RUNTIME_SCHEMA_INVALID"),
        (
            contract_approval,
            ContractApproval,
            "CONTRACT_APPROVAL_RUNTIME_SCHEMA_INVALID",
        ),
        (team_manifest, TeamManifest, "TEAM_RUNTIME_SCHEMA_INVALID"),
    )
    collection_records = (
        (output_manifests, OutputManifest, "OUTPUT_MANIFEST_RUNTIME_SCHEMA_INVALID"),
        (evidence, Evidence, "EVIDENCE_RUNTIME_SCHEMA_INVALID"),
        (findings, Finding, "FINDING_RUNTIME_SCHEMA_INVALID"),
        (challenges, Challenge, "CHALLENGE_RUNTIME_SCHEMA_INVALID"),
    )
    for value, expected, reason in scalar_records:
        if not conforms_to_dataclass(value, expected):
            reasons.add(reason)
    for values, expected, reason in collection_records:
        if any(not conforms_to_dataclass(value, expected) for value in values):
            reasons.add(reason)

    required_event_fields: dict[str, type[object]] = {
        "seq": int,
        "event_type": str,
        "run_id": str,
        "run_nonce": str,
        "contract_digest": str,
        "candidate_digest": str,
        "actor_id": str,
        "actor_role": str,
        "status": str,
        "previous_event_hash": str,
        "actor_mac": str,
        "event_hash": str,
    }
    allowed_event_fields = set(required_event_fields) | {"output_manifest_digest"}
    for record in events:
        if not isinstance(record, Mapping):
            reasons.add("EVENT_RUNTIME_SCHEMA_INVALID")
            continue
        if set(record) - allowed_event_fields:
            reasons.add("EVENT_RUNTIME_SCHEMA_INVALID")
        if any(
            field not in record or type(record[field]) is not expected
            for field, expected in required_event_fields.items()
        ):
            reasons.add("EVENT_RUNTIME_SCHEMA_INVALID")
            continue
        if "output_manifest_digest" in record and type(record["output_manifest_digest"]) is not str:
            reasons.add("EVENT_RUNTIME_SCHEMA_INVALID")
    return reasons


def _semantic_schema_reasons(
    *,
    run: Run,
    contract: Contract,
    contract_approval: ContractApproval,
    team_manifest: TeamManifest,
    output_manifests: tuple[OutputManifest, ...],
    evidence: tuple[Evidence, ...],
    findings: tuple[Finding, ...],
    challenges: tuple[Challenge, ...],
    events: tuple[Mapping[str, object], ...],
) -> set[str]:
    """Enforce non-empty, identifier, digest and enum-adjacent invariants."""

    reasons: set[str] = set()
    if not (
        _safe_id(run.run_id)
        and _safe_id(run.contract_id)
        and _safe_id(run.candidate_id)
        and _digest(run.contract_digest)
        and _digest(run.candidate_digest)
        and _digest(run.team_manifest_digest)
        and _nonempty(run.run_nonce)
        and run.branch_attempt >= 1
        and _digest(run.environment_digest)
    ):
        reasons.add("RUN_SCHEMA_INVALID")
    if not (
        _safe_id(contract.contract_id)
        and _digest(contract.contract_digest)
        and all(_nonempty(item) for item in contract.unresolved_ambiguities)
    ):
        reasons.add("CONTRACT_SCHEMA_INVALID")
    if not (
        _safe_id(contract_approval.authority_id)
        and _safe_id(contract_approval.contract_id)
        and _digest(contract_approval.contract_digest)
        and _nonempty(contract_approval.approved_at)
        and _nonempty(contract_approval.nonce)
        and _hmac_digest(contract_approval.approval_mac)
    ):
        reasons.add("CONTRACT_APPROVAL_SCHEMA_INVALID")
    for criterion in contract.criteria:
        if not (
            _safe_id(criterion.criterion_id)
            and _nonempty(criterion.statement)
            and all(
                requirement.kinds
                and all(_nonempty(kind) for kind in requirement.kinds)
                and requirement.probe_ids
                and all(_safe_id(probe_id) for probe_id in requirement.probe_ids)
                for requirement in criterion.evidence_requirements
            )
        ):
            reasons.add("CONTRACT_SCHEMA_INVALID")
    for probe in contract.probes:
        input_names = [item.name for item in probe.input_bindings]
        if not (
            _safe_id(probe.probe_id)
            and _safe_id(probe.criterion_id)
            and _nonempty(probe.evidence_kind)
            and _safe_id(probe.runner_id)
            and _nonempty(probe.runner_version)
            and _digest(probe.runner_binary_digest)
            and probe.argv
            and all(_nonempty(argument) for argument in probe.argv)
            and _nonempty(probe.cwd_rel)
            and probe.timeout_seconds >= 1
            and _digest(probe.environment_policy_digest)
            and len(set(input_names)) == len(input_names)
            and all(
                _safe_id(item.name) and _digest(item.content_digest)
                for item in probe.input_bindings
            )
            and _safe_id(probe.comparator.measurement_name)
            and probe.required_artifact_kinds
            and all(_nonempty(kind) for kind in probe.required_artifact_kinds)
        ):
            reasons.add("CONTRACT_PROBE_SCHEMA_INVALID")
    if not _safe_id(team_manifest.manager_id):
        reasons.add("TEAM_SCHEMA_INVALID")
    for agent in team_manifest.agents:
        if not (
            _safe_id(agent.agent_id)
            and _safe_id(agent.output_prefix)
        ):
            reasons.add("TEAM_SCHEMA_INVALID")
    for manifest in output_manifests:
        bindings = (
            *manifest.evidence_bindings,
            *manifest.finding_bindings,
            *manifest.challenge_bindings,
        )
        if not (
            _safe_id(manifest.manifest_id)
            and _safe_id(manifest.run_id)
            and _nonempty(manifest.run_nonce)
            and _safe_id(manifest.agent_id)
            and _digest(manifest.contract_digest)
            and _digest(manifest.candidate_digest)
            and _digest(manifest.environment_digest)
            and manifest.branch_attempt >= 1
            and _digest(manifest.manifest_digest)
            and _hmac_digest(manifest.manifest_mac)
            and all(_safe_id(item.record_id) and _digest(item.record_digest) for item in bindings)
            and len(set(manifest.input_manifest_digests))
            == len(manifest.input_manifest_digests)
            and all(_digest(item) for item in manifest.input_manifest_digests)
        ):
            reasons.add("OUTPUT_MANIFEST_SCHEMA_INVALID")
    for item in evidence:
        assertion_ids = [assertion.assertion_id for assertion in item.assertions]
        if not (
            _safe_id(item.evidence_id)
            and _safe_id(item.run_id)
            and _nonempty(item.run_nonce)
            and _safe_id(item.producer_agent)
            and item.branch_attempt >= 1
            and _digest(item.environment_digest)
            and _digest(item.contract_digest)
            and _digest(item.candidate_digest)
            and item.criterion_ids
            and len(set(item.criterion_ids)) == len(item.criterion_ids)
            and all(_safe_id(value) for value in item.criterion_ids)
            and _nonempty(item.kind)
            and _safe_id(item.probe_id)
            and _digest(item.probe_spec_digest)
            and _safe_id(item.runner_id)
            and _digest(item.runner_binary_digest)
            and _digest(item.invocation_digest)
            and _safe_id(item.measurement_name)
            and item.assertions
            and len(set(assertion_ids)) == len(assertion_ids)
            and all(
                _safe_id(assertion.assertion_id)
                and _nonempty(assertion.expected)
                and _nonempty(assertion.observed)
                for assertion in item.assertions
            )
            and _nonempty(item.locator)
            and _digest(item.content_digest)
            and _nonempty(item.capture_method)
            and _nonempty(item.tool_version)
            and _nonempty(item.replay)
            and _hmac_digest(item.runner_receipt_mac)
        ):
            reasons.add("EVIDENCE_SCHEMA_INVALID")
    for finding in findings:
        if not (
            _safe_id(finding.finding_id)
            and _safe_id(finding.criterion_id)
            and _digest(finding.candidate_digest)
            and _nonempty(finding.run_nonce)
            and all(
                _nonempty(value)
                for value in (
                    finding.claim,
                    finding.expected,
                    finding.actual,
                    finding.reproduction,
                )
            )
            and finding.evidence_refs
            and len(set(finding.evidence_refs)) == len(finding.evidence_refs)
            and all(_safe_id(value) for value in finding.evidence_refs)
            and len(set(finding.reverification_evidence_refs))
            == len(finding.reverification_evidence_refs)
            and all(_safe_id(value) for value in finding.reverification_evidence_refs)
        ):
            reasons.add("FINDING_SCHEMA_INVALID")
    for challenge in challenges:
        if not (
            _safe_id(challenge.challenge_id)
            and _safe_id(challenge.run_id)
            and _nonempty(challenge.run_nonce)
            and _digest(challenge.candidate_digest)
            and _safe_id(challenge.creator_agent)
            and challenge.target_refs
            and len(set(challenge.target_refs)) == len(challenge.target_refs)
            and all(_safe_id(value) for value in challenge.target_refs)
            and _nonempty(challenge.reason)
            and _nonempty(challenge.required_probe)
            and len(set(challenge.resolution_evidence_refs))
            == len(challenge.resolution_evidence_refs)
            and all(_safe_id(value) for value in challenge.resolution_evidence_refs)
        ):
            reasons.add("CHALLENGE_SCHEMA_INVALID")
    for record in events:
        if not (
            record["seq"] >= 1
            and _nonempty(record["event_type"])
            and _safe_id(record["run_id"])
            and _nonempty(record["run_nonce"])
            and _digest(record["contract_digest"])
            and _digest(record["candidate_digest"])
            and _safe_id(record["actor_id"])
            and _nonempty(record["actor_role"])
            and _nonempty(record["status"])
            and _digest(record["previous_event_hash"])
            and _hmac_digest(record["actor_mac"])
            and _digest(record["event_hash"])
            and (
                "output_manifest_digest" not in record
                or _digest(record["output_manifest_digest"])
            )
        ):
            reasons.add("EVENT_SCHEMA_INVALID")
    return reasons


def _index_unique(items, key, duplicate_reason: str, block_reasons: set[str]):
    indexed = {}
    for item in items:
        item_key = key(item)
        if item_key in indexed:
            block_reasons.add(duplicate_reason)
        else:
            indexed[item_key] = item
    return indexed


def _validate_contract_shape(contract: Contract, block_reasons: set[str]) -> None:
    if not SAFE_ID.fullmatch(contract.contract_id):
        block_reasons.add("CONTRACT_ID_INVALID")
    if not contract.criteria:
        block_reasons.add("CONTRACT_HAS_NO_CRITERIA")
        return
    criterion_ids = [item.criterion_id for item in contract.criteria]
    if any(not item for item in criterion_ids) or len(set(criterion_ids)) != len(criterion_ids):
        block_reasons.add("CONTRACT_CRITERION_ID_INVALID")
    if not any(item.mandatory for item in contract.criteria):
        block_reasons.add("CONTRACT_HAS_NO_MANDATORY_CRITERION")
    probes_by_id = _index_unique(
        contract.probes,
        lambda item: item.probe_id,
        "CONTRACT_PROBE_ID_DUPLICATE",
        block_reasons,
    )
    if not contract.probes:
        block_reasons.add("CONTRACT_HAS_NO_PROBES")
    for probe in contract.probes:
        if not _safe_id(probe.probe_id):
            block_reasons.add("CONTRACT_PROBE_ID_INVALID")
        if probe.criterion_id not in criterion_ids:
            block_reasons.add("CONTRACT_PROBE_CRITERION_INVALID")
        if probe.verifier_role not in VERIFIER_ROLES:
            block_reasons.add("CONTRACT_PROBE_ROLE_INVALID")
        if probe.evidence_kind not in ALLOWED_EVIDENCE_KINDS:
            block_reasons.add("CONTRACT_PROBE_KIND_INVALID")
        if probe.timeout_seconds < 1 or not probe.argv:
            block_reasons.add("CONTRACT_PROBE_INVOCATION_INVALID")
        if (
            set(probe.required_artifact_kinds) != {probe.evidence_kind}
            or len(probe.required_artifact_kinds) != 1
        ):
            block_reasons.add("CONTRACT_PROBE_ARTIFACT_INVALID")
        cwd = PurePosixPath(probe.cwd_rel)
        if (
            cwd.is_absolute()
            or any(part in {"", ".."} for part in cwd.parts)
            or any(not argument for argument in probe.argv)
        ):
            block_reasons.add("CONTRACT_PROBE_INVOCATION_INVALID")
        expected = probe.comparator.expected_value
        expected_type_valid = (
            (
                probe.comparator.expected_type is MeasurementType.BOOLEAN
                and type(expected) is bool
            )
            or (
                probe.comparator.expected_type is MeasurementType.INTEGER
                and type(expected) is int
            )
            or (
                probe.comparator.expected_type is MeasurementType.STRING
                and type(expected) is str
            )
            or (
                probe.comparator.expected_type is MeasurementType.DIGEST
                and type(expected) is str
                and _digest(expected)
            )
        )
        operator_valid = (
            probe.comparator.operator is ComparatorOperator.EQUALS
            or (
                probe.comparator.operator
                in {
                    ComparatorOperator.INTEGER_LTE,
                    ComparatorOperator.INTEGER_GTE,
                }
                and probe.comparator.expected_type is MeasurementType.INTEGER
            )
        )
        if not expected_type_valid or not operator_valid:
            block_reasons.add("CONTRACT_PROBE_COMPARATOR_INVALID")
    referenced_probe_ids: set[str] = set()
    for criterion in contract.criteria:
        if not criterion.statement.strip():
            block_reasons.add("CONTRACT_CRITERION_STATEMENT_EMPTY")
        if criterion.mandatory and not criterion.evidence_requirements:
            block_reasons.add("CONTRACT_EVIDENCE_REQUIREMENT_EMPTY")
        seen_roles: set[Role] = set()
        for requirement in criterion.evidence_requirements:
            if requirement.verifier not in VERIFIER_ROLES:
                block_reasons.add("CONTRACT_VERIFIER_ROLE_INVALID")
            if requirement.verifier in seen_roles:
                block_reasons.add("CONTRACT_VERIFIER_ROLE_DUPLICATE")
            seen_roles.add(requirement.verifier)
            if not requirement.kinds or any(not kind.strip() for kind in requirement.kinds):
                block_reasons.add("CONTRACT_EVIDENCE_KIND_INVALID")
            if len(set(requirement.kinds)) != len(requirement.kinds):
                block_reasons.add("CONTRACT_EVIDENCE_KIND_DUPLICATE")
            if any(kind not in ALLOWED_EVIDENCE_KINDS for kind in requirement.kinds):
                block_reasons.add("CONTRACT_EVIDENCE_KIND_NOT_ALLOWED")
            if not requirement.probe_ids:
                block_reasons.add("CONTRACT_PROBE_REQUIREMENT_EMPTY")
            if len(set(requirement.probe_ids)) != len(requirement.probe_ids):
                block_reasons.add("CONTRACT_PROBE_REQUIREMENT_DUPLICATE")
            for probe_id in requirement.probe_ids:
                referenced_probe_ids.add(probe_id)
                probe = probes_by_id.get(probe_id)
                if (
                    probe is None
                    or probe.criterion_id != criterion.criterion_id
                    or probe.verifier_role is not requirement.verifier
                    or probe.evidence_kind not in requirement.kinds
                ):
                    block_reasons.add("CONTRACT_PROBE_REQUIREMENT_INVALID")
            mapped_kinds = {
                probes_by_id[probe_id].evidence_kind
                for probe_id in requirement.probe_ids
                if probe_id in probes_by_id
            }
            if mapped_kinds != set(requirement.kinds):
                block_reasons.add("CONTRACT_PROBE_KIND_SET_NOT_EXACT")
    if set(probes_by_id) != referenced_probe_ids:
        block_reasons.add("CONTRACT_PROBE_SET_NOT_EXACT")
    mandatory_verifiers = {
        requirement.verifier
        for criterion in contract.criteria
        if criterion.mandatory
        for requirement in criterion.evidence_requirements
    }
    if mandatory_verifiers != VERIFIER_ROLES:
        block_reasons.add("CONTRACT_REQUIRED_VERIFIER_SET_INVALID")


def _validate_team(
    *,
    run: Run,
    manifest: TeamManifest,
    trusted_team_manifest_digest: str,
    agent_keys: Mapping[str, bytes],
    block_reasons: set[str],
) -> dict[str, AgentIdentity]:
    computed = compute_team_manifest_digest(manifest)
    if computed != trusted_team_manifest_digest or computed != run.team_manifest_digest:
        block_reasons.add("TEAM_MANIFEST_DIGEST_MISMATCH")
    agents = _index_unique(
        manifest.agents,
        lambda item: item.agent_id,
        "TEAM_AGENT_ID_DUPLICATE",
        block_reasons,
    )
    roles = [item.role for item in manifest.agents]
    if set(roles) != REQUIRED_TEAM_ROLES or len(roles) != len(REQUIRED_TEAM_ROLES):
        block_reasons.add("TEAM_ROLE_SET_INVALID")
    if manifest.manager_id not in agents or agents[manifest.manager_id].role is not Role.MANAGER:
        block_reasons.add("TEAM_MANAGER_ID_INVALID")
    if any(agent_id not in agent_keys or not agent_keys[agent_id] for agent_id in agents):
        block_reasons.add("TEAM_AGENT_ATTESTATION_KEY_MISSING")
    present_keys = [agent_keys[agent_id] for agent_id in agents if agent_keys.get(agent_id)]
    key_fingerprints = [sha256(key).digest() for key in present_keys]
    if len(set(key_fingerprints)) != len(key_fingerprints):
        block_reasons.add("TEAM_AGENT_ATTESTATION_KEY_REUSED")
    if any(not SAFE_ID.fullmatch(agent_id) for agent_id in agents):
        block_reasons.add("TEAM_AGENT_ID_INVALID")
    prefixes = [item.output_prefix for item in manifest.agents]
    if any(not prefix or "/" in prefix or prefix in {".", ".."} for prefix in prefixes):
        block_reasons.add("TEAM_OUTPUT_PREFIX_INVALID")
    if len(set(prefixes)) != len(prefixes):
        block_reasons.add("TEAM_OUTPUT_PREFIX_DUPLICATE")
    return agents


def _validate_events(
    *,
    events: tuple[Mapping[str, object], ...],
    run: Run,
    agents: Mapping[str, AgentIdentity],
    agent_keys: Mapping[str, bytes],
    manifests_by_role: Mapping[Role, OutputManifest],
    block_reasons: set[str],
    human_reasons: set[str],
) -> None:
    if not events:
        block_reasons.add("EVENT_CHAIN_EMPTY")
        return
    chain_ok, chain_reason = verify_event_chain(events)
    if not chain_ok and chain_reason:
        block_reasons.add(chain_reason)
        return

    event_positions: dict[str, int] = {}
    required_role = {
        "candidate_sealed": Role.MANAGER,
        "whitebox_completed": Role.WHITEBOX,
        "journey_completed": Role.JOURNEY,
        "challenge_completed": Role.CHALLENGER,
    }
    manifest_role_for_event = {
        "whitebox_completed": Role.WHITEBOX,
        "journey_completed": Role.JOURNEY,
        "challenge_completed": Role.CHALLENGER,
    }
    for record in events:
        actor_id = record.get("actor_id")
        actor_role_raw = record.get("actor_role")
        if not isinstance(actor_id, str) or actor_id not in agents:
            block_reasons.add("EVENT_ACTOR_UNKNOWN")
            continue
        identity = agents[actor_id]
        if actor_role_raw != identity.role.value:
            block_reasons.add("EVENT_ACTOR_ROLE_MISMATCH")
        key = agent_keys.get(actor_id)
        if not key or not verify_event_actor(record, key):
            block_reasons.add("EVENT_ACTOR_ATTESTATION_INVALID")
        if record.get("run_id") != run.run_id:
            block_reasons.add("EVENT_RUN_MISMATCH")
        if record.get("run_nonce") != run.run_nonce:
            block_reasons.add("EVENT_RUN_NONCE_MISMATCH")
        if record.get("contract_digest") != run.contract_digest:
            block_reasons.add("EVENT_CONTRACT_MISMATCH")
        if record.get("candidate_digest") != run.candidate_digest:
            block_reasons.add("EVENT_CANDIDATE_MISMATCH")
        event_type = record.get("event_type")
        if event_type not in ALLOWED_EVENT_TYPES:
            block_reasons.add("EVENT_TYPE_NOT_ALLOWED")
            continue
        if event_type == "environment_error":
            if record.get("status") not in {"failed", "environment_error"}:
                block_reasons.add("ENVIRONMENT_ERROR_EVENT_STATUS_INVALID")
            human_reasons.add("ENVIRONMENT_ERROR")
            continue
        if event_type in required_role:
            if identity.role is not required_role[event_type]:
                block_reasons.add("EVENT_ROLE_NOT_AUTHORIZED")
            if event_type in event_positions:
                block_reasons.add("REQUIRED_EVENT_DUPLICATE")
            if record.get("status") != "complete":
                block_reasons.add("REQUIRED_EVENT_STATUS_INVALID")
            event_positions[event_type] = int(record["seq"])
            manifest_role = manifest_role_for_event.get(event_type)
            if manifest_role is not None:
                expected_digest = manifests_by_role.get(manifest_role)
                if (
                    expected_digest is None
                    or record.get("output_manifest_digest")
                    != expected_digest.manifest_digest
                ):
                    block_reasons.add("EVENT_OUTPUT_MANIFEST_MISMATCH")

    required_events = set(required_role)
    if set(event_positions) != required_events:
        block_reasons.add("REQUIRED_EVENT_MISSING")
        return
    seal = event_positions["candidate_sealed"]
    whitebox = event_positions["whitebox_completed"]
    journey = event_positions["journey_completed"]
    challenge = event_positions["challenge_completed"]
    if not (seal < whitebox < challenge and seal < journey < challenge):
        block_reasons.add("EVENT_STATE_TRANSITION_INVALID")


def evaluate_gate(
    *,
    run: Run,
    contract: Contract,
    contract_approval: ContractApproval,
    team_manifest: TeamManifest,
    output_manifests: Iterable[OutputManifest],
    evidence: Iterable[Evidence],
    findings: Iterable[Finding],
    challenges: Iterable[Challenge],
    events: Iterable[Mapping[str, object]],
    candidate_root: Path,
    evidence_root: Path,
    trusted_candidate_store: Path,
    trusted_evidence_store: Path,
    trusted_team_manifest_digest: str,
    approval_keys: Mapping[str, bytes],
    agent_keys: Mapping[str, bytes],
    trusted_runner_keys: Mapping[str, bytes],
    run_nonce_registry: RunNonceRegistry,
    gate_id: str,
    gate_signing_key: bytes,
) -> GateResult:
    if type(gate_id) is not str or not _safe_id(gate_id):
        raise ValueError("gate_id must be a safe non-empty identifier")
    if type(gate_signing_key) is not bytes or not gate_signing_key:
        raise ValueError("gate_signing_key must be non-empty bytes")
    output_manifests = tuple(output_manifests)
    evidence = tuple(evidence)
    findings = tuple(findings)
    challenges = tuple(challenges)
    events = tuple(events)
    block_reasons: set[str] = set()
    human_reasons: set[str] = set()
    invalid_evidence: set[str] = set()
    missing_criteria: set[str] = set()
    blocking_findings: set[str] = set()

    def emit_result(
        outcome: Decision,
        reasons: set[str] | tuple[str, ...],
        *,
        blocking: set[str] | tuple[str, ...] = (),
        missing: set[str] | tuple[str, ...] = (),
        invalid: set[str] | tuple[str, ...] = (),
    ) -> GateResult:
        return sign_gate_result(
            GateResult(
                outcome=outcome,
                reason_codes=tuple(sorted(reasons)),
                gate_id=gate_id,
                run_id=run.run_id if isinstance(run, Run) else "",
                run_nonce=run.run_nonce if isinstance(run, Run) else "",
                contract_digest=run.contract_digest if isinstance(run, Run) else "",
                candidate_digest=run.candidate_digest if isinstance(run, Run) else "",
                evidence_digest=(
                    evidence_root.name
                    if isinstance(evidence_root, Path) and _digest(evidence_root.name)
                    else ""
                ),
                output_manifest_digests=tuple(
                    sorted(
                        manifest.manifest_digest
                        for manifest in output_manifests
                        if isinstance(manifest, OutputManifest)
                        and _digest(manifest.manifest_digest)
                    )
                ),
                blocking_findings=tuple(sorted(blocking)),
                missing_criteria=tuple(sorted(missing)),
                invalid_evidence=tuple(sorted(invalid)),
            ),
            gate_signing_key,
        )

    runtime_reasons = _runtime_schema_reasons(
        run=run,
        contract=contract,
        contract_approval=contract_approval,
        team_manifest=team_manifest,
        output_manifests=output_manifests,
        evidence=evidence,
        findings=findings,
        challenges=challenges,
        events=events,
    )
    if runtime_reasons:
        return emit_result(Decision.BLOCKED, runtime_reasons)
    block_reasons.update(
        _semantic_schema_reasons(
            run=run,
            contract=contract,
            contract_approval=contract_approval,
            team_manifest=team_manifest,
            output_manifests=output_manifests,
            evidence=evidence,
            findings=findings,
            challenges=challenges,
            events=events,
        )
    )

    _validate_contract_shape(contract, block_reasons)
    if not SAFE_ID.fullmatch(run.run_id) or not SAFE_ID.fullmatch(run.candidate_id):
        block_reasons.add("RUN_OR_CANDIDATE_ID_INVALID")
    computed_contract_digest = compute_contract_digest(contract)
    if (
        computed_contract_digest != contract.contract_digest
        or computed_contract_digest != run.contract_digest
        or run.contract_id != contract.contract_id
    ):
        block_reasons.add("CONTRACT_CONTENT_DIGEST_MISMATCH")
    if not contract.approved or contract.unresolved_ambiguities:
        human_reasons.add("CONTRACT_NOT_APPROVED_OR_AMBIGUOUS")
    approval_key = approval_keys.get(contract_approval.authority_id)
    if (
        not approval_key
        or not contract_approval.approved_at
        or not contract_approval.nonce
        or contract_approval.contract_id != contract.contract_id
        or contract_approval.contract_digest != computed_contract_digest
        or not verify_contract_approval(contract_approval, approval_key)
    ):
        block_reasons.add("CONTRACT_APPROVAL_INVALID")

    try:
        verify_sealed_snapshot(
            candidate_root,
            trusted_candidate_store,
            run.candidate_digest,
        )
    except (SnapshotError, FileNotFoundError, ValueError, OSError):
        block_reasons.add("CANDIDATE_SNAPSHOT_INVALID")
    try:
        evidence_snapshot_digest = evidence_root.name
        if not _digest(evidence_snapshot_digest):
            raise SnapshotError("evidence snapshot path is not content addressed")
        verify_sealed_snapshot(
            evidence_root,
            trusted_evidence_store,
            evidence_snapshot_digest,
        )
    except (SnapshotError, FileNotFoundError, ValueError, OSError):
        evidence_snapshot_digest = ""
        block_reasons.add("EVIDENCE_SNAPSHOT_INVALID")

    agents = _validate_team(
        run=run,
        manifest=team_manifest,
        trusted_team_manifest_digest=trusted_team_manifest_digest,
        agent_keys=agent_keys,
        block_reasons=block_reasons,
    )

    runner_ids = {probe.runner_id for probe in contract.probes}
    if any(not trusted_runner_keys.get(runner_id) for runner_id in runner_ids):
        block_reasons.add("RUNNER_ATTESTATION_KEY_MISSING")
    valid_runner_keys = tuple(
        key
        for key in trusted_runner_keys.values()
        if type(key) is bytes and key
    )
    if len(valid_runner_keys) != len(trusted_runner_keys):
        block_reasons.add("RUNNER_ATTESTATION_KEY_MISSING")
    runner_fingerprints = [
        sha256(key).digest()
        for key in valid_runner_keys
    ]
    agent_fingerprints = {
        sha256(key).digest() for key in agent_keys.values() if key
    }
    if (
        len(set(runner_fingerprints)) != len(runner_fingerprints)
        or any(item in agent_fingerprints for item in runner_fingerprints)
    ):
        block_reasons.add("RUNNER_ATTESTATION_KEY_NOT_INDEPENDENT")
    approval_fingerprints = [
        sha256(key).digest() for key in approval_keys.values() if key
    ]
    gate_fingerprint = sha256(gate_signing_key).digest()
    if (
        len(set(approval_fingerprints)) != len(approval_fingerprints)
        or any(
            item in agent_fingerprints
            or item in set(runner_fingerprints)
            or item == gate_fingerprint
            for item in approval_fingerprints
        )
    ):
        block_reasons.add("APPROVAL_AUTHORITY_KEY_NOT_INDEPENDENT")
    non_gate_fingerprints = (
        agent_fingerprints | set(runner_fingerprints) | set(approval_fingerprints)
    )
    if gate_fingerprint in non_gate_fingerprints:
        block_reasons.add("GATE_SIGNING_KEY_NOT_INDEPENDENT")

    try:
        nonce_consumed = run_nonce_registry.consume(
            run.run_nonce,
            run_id=run.run_id,
            contract_digest=run.contract_digest,
            candidate_digest=run.candidate_digest,
            team_manifest_digest=run.team_manifest_digest,
            environment_digest=run.environment_digest,
            branch_attempt=run.branch_attempt,
        )
    except (OSError, TypeError, ValueError):
        nonce_consumed = False
    if not nonce_consumed:
        block_reasons.add("RUN_NONCE_UNKNOWN_MISMATCH_OR_REPLAYED")

    manifests_by_role: dict[Role, OutputManifest] = {}
    manifest_ids: set[str] = set()
    expected_evidence_bindings: dict[str, str] = {}
    expected_evidence_producers: dict[str, tuple[Role, str]] = {}
    expected_finding_bindings: dict[str, str] = {}
    expected_challenge_bindings: dict[str, str] = {}
    for manifest in output_manifests:
        if manifest.manifest_id in manifest_ids:
            block_reasons.add("OUTPUT_MANIFEST_ID_DUPLICATE")
        manifest_ids.add(manifest.manifest_id)
        if manifest.role not in OUTPUT_ROLES or manifest.role in manifests_by_role:
            block_reasons.add("OUTPUT_MANIFEST_ROLE_SET_INVALID")
        else:
            manifests_by_role[manifest.role] = manifest
        identity = agents.get(manifest.agent_id)
        if identity is None or identity.role is not manifest.role:
            block_reasons.add("OUTPUT_MANIFEST_AGENT_ROLE_INVALID")
        key = agent_keys.get(manifest.agent_id)
        if not key or not verify_output_manifest(manifest, key):
            block_reasons.add("OUTPUT_MANIFEST_ATTESTATION_INVALID")
        if (
            manifest.run_id != run.run_id
            or manifest.run_nonce != run.run_nonce
            or manifest.contract_digest != run.contract_digest
            or manifest.candidate_digest != run.candidate_digest
            or manifest.branch_attempt != run.branch_attempt
            or manifest.environment_digest != run.environment_digest
        ):
            block_reasons.add("OUTPUT_MANIFEST_BINDING_INVALID")
        if manifest.status is BranchStatus.ENVIRONMENT_ERROR:
            human_reasons.add("ENVIRONMENT_ERROR")
        elif manifest.status is not BranchStatus.COMPLETE:
            human_reasons.add("VERIFICATION_BRANCH_INCOMPLETE")
        if manifest.role is Role.CHALLENGER and (
            manifest.evidence_bindings or manifest.finding_bindings
        ):
            block_reasons.add("CHALLENGER_OUTPUT_TYPE_VIOLATION")
        if manifest.role in VERIFIER_ROLES and manifest.challenge_bindings:
            block_reasons.add("VERIFIER_OUTPUT_TYPE_VIOLATION")
        if manifest.role in VERIFIER_ROLES and manifest.input_manifest_digests:
            block_reasons.add("VERIFIER_INPUT_MANIFEST_SET_INVALID")
        if manifest.role in VERIFIER_ROLES and not manifest.evidence_bindings:
            block_reasons.add("VERIFIER_EVIDENCE_BINDING_SET_INVALID")
        for binding in manifest.evidence_bindings:
            expected_evidence_producers[binding.record_id] = (
                manifest.role,
                manifest.agent_id,
            )
        for binding, target, reason in (
            *(
                (item, expected_evidence_bindings, "EVIDENCE_BOUND_BY_MULTIPLE_MANIFESTS")
                for item in manifest.evidence_bindings
            ),
            *(
                (item, expected_finding_bindings, "FINDING_BOUND_BY_MULTIPLE_MANIFESTS")
                for item in manifest.finding_bindings
            ),
            *(
                (item, expected_challenge_bindings, "CHALLENGE_BOUND_BY_MULTIPLE_MANIFESTS")
                for item in manifest.challenge_bindings
            ),
        ):
            if binding.record_id in target:
                block_reasons.add(reason)
            target[binding.record_id] = binding.record_digest

    if set(manifests_by_role) != OUTPUT_ROLES:
        block_reasons.add("OUTPUT_MANIFEST_ROLE_SET_INVALID")
    challenger_manifest = manifests_by_role.get(Role.CHALLENGER)
    expected_challenger_inputs = {
        manifests_by_role[role].manifest_digest
        for role in VERIFIER_ROLES
        if role in manifests_by_role
    }
    if (
        challenger_manifest is None
        or set(challenger_manifest.input_manifest_digests)
        != expected_challenger_inputs
        or len(challenger_manifest.input_manifest_digests)
        != len(expected_challenger_inputs)
    ):
        block_reasons.add("CHALLENGER_INPUT_MANIFEST_SET_MISMATCH")

    evidence_by_id = _index_unique(
        evidence,
        lambda item: item.evidence_id,
        "EVIDENCE_ID_DUPLICATE",
        block_reasons,
    )
    findings_by_id = _index_unique(
        findings,
        lambda item: item.finding_id,
        "FINDING_ID_DUPLICATE",
        block_reasons,
    )
    challenges_by_id = _index_unique(
        challenges,
        lambda item: item.challenge_id,
        "CHALLENGE_ID_DUPLICATE",
        block_reasons,
    )
    if set(evidence_by_id) != set(expected_evidence_bindings):
        block_reasons.add("EVIDENCE_OUTPUT_SET_MISMATCH")
    if set(findings_by_id) != set(expected_finding_bindings):
        block_reasons.add("FINDING_OUTPUT_SET_MISMATCH")
    if set(challenges_by_id) != set(expected_challenge_bindings):
        block_reasons.add("CHALLENGE_OUTPUT_SET_MISMATCH")
    for record_id, record in evidence_by_id.items():
        if expected_evidence_bindings.get(record_id) != compute_record_digest(record):
            block_reasons.add("EVIDENCE_RECORD_DIGEST_MISMATCH")
            invalid_evidence.add(record_id)
        if expected_evidence_producers.get(record_id) != (
            record.producer_role,
            record.producer_agent,
        ):
            block_reasons.add("EVIDENCE_MANIFEST_PRODUCER_MISMATCH")
            invalid_evidence.add(record_id)
    for record_id, record in findings_by_id.items():
        if expected_finding_bindings.get(record_id) != compute_record_digest(record):
            block_reasons.add("FINDING_RECORD_DIGEST_MISMATCH")
            blocking_findings.add(record_id)
    for record_id, record in challenges_by_id.items():
        if expected_challenge_bindings.get(record_id) != compute_record_digest(record):
            block_reasons.add("CHALLENGE_RECORD_DIGEST_MISMATCH")

    _validate_events(
        events=events,
        run=run,
        agents=agents,
        agent_keys=agent_keys,
        manifests_by_role=manifests_by_role,
        block_reasons=block_reasons,
        human_reasons=human_reasons,
    )

    known_criteria = {item.criterion_id: item for item in contract.criteria}
    known_probes = {item.probe_id: item for item in contract.probes}
    successful_probes: set[str] = set()
    seen_probe_evidence: set[str] = set()
    valid_pass_evidence: set[str] = set()
    for item in evidence:
        manifest = manifests_by_role.get(item.producer_role)
        identity = agents.get(item.producer_agent)
        probe = known_probes.get(item.probe_id)
        valid = True
        if (
            manifest is None
            or identity is None
            or identity.role is not item.producer_role
            or manifest.agent_id != item.producer_agent
            or item.run_id != run.run_id
            or item.run_nonce != run.run_nonce
            or item.contract_digest != run.contract_digest
            or item.candidate_digest != run.candidate_digest
            or item.branch_attempt != run.branch_attempt
            or item.branch_attempt != manifest.branch_attempt
            or item.environment_digest != run.environment_digest
            or item.environment_digest != manifest.environment_digest
            or not item.complete
            or item.kind not in ALLOWED_EVIDENCE_KINDS
        ):
            valid = False
            block_reasons.add("EVIDENCE_BINDING_INVALID")
        if manifest is not None and identity is not None:
            expected_prefix = PurePosixPath(
                "runs",
                run.run_id,
                identity.output_prefix,
                identity.agent_id,
                f"attempt-{manifest.branch_attempt}",
            )
            locator_path = PurePosixPath(item.locator)
            try:
                locator_path.relative_to(expected_prefix)
            except ValueError:
                valid = False
                block_reasons.add("EVIDENCE_ROLE_PATH_INVALID")
        try:
            evidence_path = resolve_evidence_locator(evidence_root, item.locator)
            if sha256_file(evidence_path) != item.content_digest:
                valid = False
                block_reasons.add("EVIDENCE_CONTENT_DIGEST_MISMATCH")
        except (FileNotFoundError, ValueError, OSError):
            valid = False
            block_reasons.add("EVIDENCE_LOCATOR_INVALID")
        if item.probe_id in seen_probe_evidence:
            valid = False
            block_reasons.add("PROBE_EVIDENCE_DUPLICATE")
        seen_probe_evidence.add(item.probe_id)
        runner_key = trusted_runner_keys.get(item.runner_id)
        if (
            probe is None
            or item.probe_spec_digest != compute_probe_spec_digest(probe)
            or item.invocation_digest != compute_invocation_digest(probe)
            or item.runner_id != probe.runner_id
            or item.tool_version != probe.runner_version
            or item.runner_binary_digest != probe.runner_binary_digest
            or item.producer_role is not probe.verifier_role
            or item.kind != probe.evidence_kind
            or item.kind not in probe.required_artifact_kinds
            or item.criterion_ids != (probe.criterion_id,)
            or item.capture_method != probe.runner_id
            or not runner_key
            or not verify_runner_receipt(item, runner_key)
        ):
            valid = False
            block_reasons.add("RUNNER_RECEIPT_OR_PROBE_BINDING_INVALID")
        if not item.assertions:
            valid = False
            block_reasons.add("EVIDENCE_ASSERTIONS_EMPTY")
        assertion_pass = bool(item.assertions) and all(assertion.passed for assertion in item.assertions)
        if item.outcome is EvidenceOutcome.PASS and not assertion_pass:
            valid = False
            block_reasons.add("EVIDENCE_OUTCOME_ASSERTION_MISMATCH")
        elif item.outcome is EvidenceOutcome.FAIL and assertion_pass:
            valid = False
            block_reasons.add("EVIDENCE_OUTCOME_ASSERTION_MISMATCH")
        elif item.outcome not in {
            EvidenceOutcome.PASS,
            EvidenceOutcome.FAIL,
            EvidenceOutcome.ERROR,
        }:
            valid = False
            block_reasons.add("EVIDENCE_OUTCOME_INVALID")
        if any(criterion_id not in known_criteria for criterion_id in item.criterion_ids):
            valid = False
            block_reasons.add("EVIDENCE_REFERENCES_UNKNOWN_CRITERION")
        if not valid:
            invalid_evidence.add(item.evidence_id)
            continue
        if item.execution_status is not ExecutionStatus.EXECUTED:
            if item.outcome is not EvidenceOutcome.ERROR:
                block_reasons.add("EVIDENCE_DERIVED_OUTCOME_MISMATCH")
                invalid_evidence.add(item.evidence_id)
            human_reasons.add("EVIDENCE_TOOL_OR_ENVIRONMENT_ERROR")
            continue
        try:
            derived_pass = comparator_passes(probe, item)
        except ValueError:
            invalid_evidence.add(item.evidence_id)
            block_reasons.add("PROBE_COMPARATOR_INVALID")
            continue
        derived_outcome = (
            EvidenceOutcome.PASS if derived_pass else EvidenceOutcome.FAIL
        )
        if item.outcome is not derived_outcome:
            invalid_evidence.add(item.evidence_id)
            block_reasons.add("EVIDENCE_DERIVED_OUTCOME_MISMATCH")
        if not derived_pass:
            criterion = known_criteria[probe.criterion_id]
            if criterion.mandatory:
                block_reasons.add("MANDATORY_PROBE_FAILED")
            else:
                human_reasons.add("OPTIONAL_PROBE_FAILED")
            continue
        valid_pass_evidence.add(item.evidence_id)
        successful_probes.add(item.probe_id)

    for criterion in contract.criteria:
        if not criterion.mandatory:
            continue
        for requirement in criterion.evidence_requirements:
            if not set(requirement.probe_ids).issubset(successful_probes):
                missing_criteria.add(criterion.criterion_id)
                human_reasons.add("MANDATORY_EVIDENCE_MISSING")

    for finding in findings:
        criterion = known_criteria.get(finding.criterion_id)
        if criterion is None:
            block_reasons.add("FINDING_REFERENCES_UNKNOWN_CRITERION")
            blocking_findings.add(finding.finding_id)
            continue
        if finding.candidate_digest != run.candidate_digest:
            block_reasons.add("FINDING_CANDIDATE_MISMATCH")
            blocking_findings.add(finding.finding_id)
        if finding.run_nonce != run.run_nonce:
            block_reasons.add("FINDING_RUN_NONCE_MISMATCH")
            blocking_findings.add(finding.finding_id)
        if not finding.evidence_refs or any(
            reference not in evidence_by_id or reference in invalid_evidence
            for reference in finding.evidence_refs
        ):
            block_reasons.add("FINDING_EVIDENCE_INVALID")
            blocking_findings.add(finding.finding_id)
        effective_rank = max(
            SEVERITY_RANK[finding.severity],
            SEVERITY_RANK[criterion.severity_on_fail],
        )
        if finding.status in {FindingStatus.OPEN, FindingStatus.FIXED}:
            if criterion.mandatory or effective_rank >= SEVERITY_RANK[Severity.HIGH]:
                block_reasons.add("OPEN_OR_UNVERIFIED_FINDING")
                blocking_findings.add(finding.finding_id)
            else:
                human_reasons.add("NONBLOCKING_FINDING_OPEN")
        elif finding.status is FindingStatus.REVERIFIED:
            # A finding discovered against the current sealed candidate cannot
            # be fixed inside that same run.  Candidate changes invalidate the
            # entire evidence set and require a new nonce and full rerun; old
            # findings remain in the prior run's audit history only.
            block_reasons.add("FINDING_REVERIFICATION_REQUIRES_NEW_RUN")
            blocking_findings.add(finding.finding_id)

    challenger_manifest = manifests_by_role.get(Role.CHALLENGER)
    for challenge in challenges:
        if (
            challenger_manifest is None
            or challenge.creator_agent != challenger_manifest.agent_id
            or challenge.run_id != run.run_id
            or challenge.run_nonce != run.run_nonce
            or challenge.candidate_digest != run.candidate_digest
        ):
            block_reasons.add("CHALLENGE_BINDING_INVALID")
        known_target_ids = set(evidence_by_id) | set(findings_by_id)
        if not challenge.target_refs or any(
            reference not in known_target_ids for reference in challenge.target_refs
        ):
            block_reasons.add("CHALLENGE_TARGET_INVALID")
        if challenge.status is ChallengeStatus.OPEN:
            human_reasons.add("UNRESOLVED_CHALLENGE")
        elif challenge.status is ChallengeStatus.NEEDS_HUMAN:
            human_reasons.add("CHALLENGE_NEEDS_HUMAN")
        elif challenge.status is ChallengeStatus.RESOLVED:
            # The current one-attempt protocol cannot prove that a resolution
            # receipt was produced after, and specifically for, this challenge.
            # Fail closed until the targeted-probe attempt protocol is present.
            human_reasons.add("CHALLENGE_RESOLUTION_REQUIRES_TARGETED_RERUN")

    if invalid_evidence:
        block_reasons.add("INVALID_EVIDENCE")

    # Recheck the complete evidence snapshot immediately before signing.  This
    # catches ordinary retention/cleanup races during evaluation; production
    # still needs a non-rollbackable snapshot store as a deployment boundary.
    if evidence_snapshot_digest:
        try:
            verify_sealed_snapshot(
                evidence_root,
                trusted_evidence_store,
                evidence_snapshot_digest,
            )
        except (SnapshotError, FileNotFoundError, ValueError, OSError):
            block_reasons.add("EVIDENCE_SNAPSHOT_FINAL_RECHECK_FAILED")

    if block_reasons:
        outcome = Decision.BLOCKED
        reasons = block_reasons | human_reasons
    elif human_reasons:
        outcome = Decision.NEEDS_HUMAN
        reasons = human_reasons
    else:
        outcome = Decision.READY_FOR_HUMAN_APPROVAL
        reasons = {"ALL_MANDATORY_EVIDENCE_VALID"}

    return emit_result(
        outcome,
        reasons,
        blocking=blocking_findings,
        missing=missing_criteria,
        invalid=invalid_evidence,
    )
