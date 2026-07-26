#!/usr/bin/env python3
"""Run a synthetic READY -> BLOCKED -> READY ProofRail journey.

This example uses fixed, public demo keys and throwaway temporary files.  The
keys demonstrate binding and verification only; they are not production
credentials and must never be reused outside this script.
"""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import stat
import tempfile

from proofrail.bindings import (
    compute_contract_digest,
    compute_team_manifest_digest,
    make_contract_approval,
    make_output_manifest,
)
from proofrail.digests import sha256_bytes, sha256_file
from proofrail.gate import evaluate_gate
from proofrail.ledger import EventLedger
from proofrail.models import (
    AgentIdentity,
    BranchStatus,
    ComparatorOperator,
    ComparatorSpec,
    Contract,
    Criterion,
    Decision,
    Evidence,
    EvidenceAssertion,
    EvidenceOutcome,
    EvidenceRequirement,
    ExecutionStatus,
    InputBinding,
    MeasurementType,
    OutputManifest,
    ProbeSpec,
    Role,
    Run,
    Severity,
    TeamManifest,
)
from proofrail.receipts import (
    compute_invocation_digest,
    compute_probe_spec_digest,
    sign_runner_receipt,
)
from proofrail.results import verify_gate_result
from proofrail.run_registry import RunNonceRegistry
from proofrail.snapshot import create_sealed_snapshot


AGENT_KEYS = {
    "manager": b"public-demo-manager-key",
    "contract": b"public-demo-contract-key",
    "whitebox": b"public-demo-whitebox-key",
    "journey": b"public-demo-journey-key",
    "challenger": b"public-demo-challenger-key",
}
APPROVAL_KEYS = {"demo-authority": b"public-demo-approval-key"}
RUNNER_KEYS = {
    "privacy-scan": b"public-demo-privacy-runner-key",
    "recipient-check": b"public-demo-recipient-runner-key",
}
GATE_KEY = b"public-demo-gate-result-key"
ENVIRONMENT_DIGEST = sha256_bytes(b"proofrail-five-minute-offline-demo-v1")
LOCAL_HOME_PREFIX = "/" + "Users/"
EXPECTED_OUTCOMES = (
    Decision.READY_FOR_HUMAN_APPROVAL,
    Decision.BLOCKED,
    Decision.READY_FOR_HUMAN_APPROVAL,
)


def _team_manifest() -> TeamManifest:
    return TeamManifest(
        manager_id="manager",
        agents=(
            AgentIdentity("manager", Role.MANAGER, "manager"),
            AgentIdentity("contract", Role.CONTRACT, "contract"),
            AgentIdentity("whitebox", Role.WHITEBOX, "whitebox"),
            AgentIdentity("journey", Role.JOURNEY, "journey"),
            AgentIdentity("challenger", Role.CHALLENGER, "challenger"),
        ),
    )


def _probe(
    *,
    probe_id: str,
    role: Role,
    runner_id: str,
    evidence_kind: str,
    candidate_digest: str,
) -> ProbeSpec:
    return ProbeSpec(
        probe_id=probe_id,
        criterion_id="privacy-safe-report",
        verifier_role=role,
        evidence_kind=evidence_kind,
        runner_id=runner_id,
        runner_version="demo-1",
        runner_binary_digest=sha256_bytes(f"{runner_id}-demo-v1".encode()),
        argv=("proofrail-demo-check", runner_id),
        cwd_rel=".",
        timeout_seconds=30,
        environment_policy_digest=ENVIRONMENT_DIGEST,
        input_bindings=(InputBinding("candidate", candidate_digest),),
        comparator=ComparatorSpec(
            measurement_name="privacy_safe",
            operator=ComparatorOperator.EQUALS,
            expected_type=MeasurementType.BOOLEAN,
            expected_value=True,
        ),
        required_artifact_kinds=(evidence_kind,),
    )


def _contract(candidate_digest: str) -> tuple[Contract, ProbeSpec, ProbeSpec]:
    whitebox_probe = _probe(
        probe_id="scan-local-paths",
        role=Role.WHITEBOX,
        runner_id="privacy-scan",
        evidence_kind="scan_report",
        candidate_digest=candidate_digest,
    )
    journey_probe = _probe(
        probe_id="recipient-opens-report",
        role=Role.JOURNEY,
        runner_id="recipient-check",
        evidence_kind="journey_step",
        candidate_digest=candidate_digest,
    )
    unsigned = Contract(
        contract_id="demo-privacy-contract",
        contract_digest="",
        approved=True,
        criteria=(
            Criterion(
                criterion_id="privacy-safe-report",
                statement="The recipient-facing report contains no local user path",
                severity_on_fail=Severity.CRITICAL,
                evidence_requirements=(
                    EvidenceRequirement(
                        Role.WHITEBOX,
                        ("scan_report",),
                        (whitebox_probe.probe_id,),
                    ),
                    EvidenceRequirement(
                        Role.JOURNEY,
                        ("journey_step",),
                        (journey_probe.probe_id,),
                    ),
                ),
            ),
        ),
        probes=(whitebox_probe, journey_probe),
    )
    contract = replace(unsigned, contract_digest=compute_contract_digest(unsigned))
    return contract, whitebox_probe, journey_probe


def _evidence(
    *,
    root: Path,
    run: Run,
    role: Role,
    agent_id: str,
    evidence_id: str,
    filename: str,
    probe: ProbeSpec,
    passed: bool,
) -> Evidence:
    locator = (
        f"runs/{run.run_id}/{role.value}/{agent_id}/attempt-1/{filename}"
    )
    path = root / locator
    path.parent.mkdir(parents=True, exist_ok=True)
    outcome = EvidenceOutcome.PASS if passed else EvidenceOutcome.FAIL
    path.write_text(
        f"privacy_safe={str(passed).lower()}\noutcome={outcome.value}\n",
        encoding="utf-8",
    )
    unsigned = Evidence(
        evidence_id=evidence_id,
        run_id=run.run_id,
        run_nonce=run.run_nonce,
        branch_attempt=run.branch_attempt,
        environment_digest=run.environment_digest,
        producer_agent=agent_id,
        producer_role=role,
        contract_digest=run.contract_digest,
        candidate_digest=run.candidate_digest,
        criterion_ids=("privacy-safe-report",),
        kind=probe.evidence_kind,
        probe_id=probe.probe_id,
        probe_spec_digest=compute_probe_spec_digest(probe),
        runner_id=probe.runner_id,
        runner_binary_digest=probe.runner_binary_digest,
        invocation_digest=compute_invocation_digest(probe),
        execution_status=ExecutionStatus.EXECUTED,
        measurement_name="privacy_safe",
        measurement_value=passed,
        outcome=outcome,
        assertions=(
            EvidenceAssertion(
                assertion_id=f"assert-{evidence_id}",
                passed=passed,
                expected="no local user path",
                observed=(
                    "no local user path"
                    if passed
                    else "synthetic local user path detected"
                ),
            ),
        ),
        locator=locator,
        content_digest=sha256_file(path),
        capture_method=probe.runner_id,
        tool_version=probe.runner_version,
        replay="PYTHONPATH=src python3 examples/five_minute_gate.py",
        runner_receipt_mac="",
    )
    return sign_runner_receipt(unsigned, RUNNER_KEYS[probe.runner_id])


def _output_manifests(
    *,
    run: Run,
    whitebox: Evidence,
    journey: Evidence,
) -> tuple[OutputManifest, ...]:
    whitebox_manifest = make_output_manifest(
        manifest_id=f"manifest-whitebox-{run.run_id}",
        run_id=run.run_id,
        run_nonce=run.run_nonce,
        contract_digest=run.contract_digest,
        candidate_digest=run.candidate_digest,
        agent_id="whitebox",
        role=Role.WHITEBOX,
        branch_attempt=run.branch_attempt,
        environment_digest=run.environment_digest,
        status=BranchStatus.COMPLETE,
        evidence=(whitebox,),
        key=AGENT_KEYS["whitebox"],
    )
    journey_manifest = make_output_manifest(
        manifest_id=f"manifest-journey-{run.run_id}",
        run_id=run.run_id,
        run_nonce=run.run_nonce,
        contract_digest=run.contract_digest,
        candidate_digest=run.candidate_digest,
        agent_id="journey",
        role=Role.JOURNEY,
        branch_attempt=run.branch_attempt,
        environment_digest=run.environment_digest,
        status=BranchStatus.COMPLETE,
        evidence=(journey,),
        key=AGENT_KEYS["journey"],
    )
    challenger_manifest = make_output_manifest(
        manifest_id=f"manifest-challenger-{run.run_id}",
        run_id=run.run_id,
        run_nonce=run.run_nonce,
        contract_digest=run.contract_digest,
        candidate_digest=run.candidate_digest,
        agent_id="challenger",
        role=Role.CHALLENGER,
        branch_attempt=run.branch_attempt,
        environment_digest=run.environment_digest,
        status=BranchStatus.COMPLETE,
        input_manifest_digests=(
            whitebox_manifest.manifest_digest,
            journey_manifest.manifest_digest,
        ),
        key=AGENT_KEYS["challenger"],
    )
    return whitebox_manifest, journey_manifest, challenger_manifest


def _events(
    *,
    path: Path,
    run: Run,
    manifests: tuple[OutputManifest, ...],
) -> tuple[dict[str, object], ...]:
    ledger = EventLedger(path)
    common = {
        "run_id": run.run_id,
        "run_nonce": run.run_nonce,
        "contract_digest": run.contract_digest,
        "candidate_digest": run.candidate_digest,
        "status": "complete",
    }
    ledger.append(
        {
            **common,
            "event_type": "candidate_sealed",
            "actor_id": "manager",
            "actor_role": Role.MANAGER.value,
        },
        signing_key=AGENT_KEYS["manager"],
    )
    for event_type, actor_id, role, manifest in (
        ("whitebox_completed", "whitebox", Role.WHITEBOX, manifests[0]),
        ("journey_completed", "journey", Role.JOURNEY, manifests[1]),
        ("challenge_completed", "challenger", Role.CHALLENGER, manifests[2]),
    ):
        ledger.append(
            {
                **common,
                "event_type": event_type,
                "actor_id": actor_id,
                "actor_role": role.value,
                "output_manifest_digest": manifest.manifest_digest,
            },
            signing_key=AGENT_KEYS[actor_id],
        )
    return tuple(dict(item) for item in ledger.read())


def _run_scenario(root: Path, scenario_id: str, report_text: str) -> dict[str, object]:
    scenario_root = root / scenario_id
    candidate_source = scenario_root / "candidate-source"
    candidate_store = scenario_root / "candidate-store"
    evidence_source = scenario_root / "evidence-source"
    evidence_store = scenario_root / "evidence-store"
    for directory in (
        candidate_source,
        candidate_store,
        evidence_source,
        evidence_store,
    ):
        directory.mkdir(parents=True)
    (candidate_source / "report.md").write_text(report_text, encoding="utf-8")

    candidate_snapshot = create_sealed_snapshot(candidate_source, candidate_store)
    passed = LOCAL_HOME_PREFIX not in report_text
    contract, whitebox_probe, journey_probe = _contract(candidate_snapshot.digest)
    approval = make_contract_approval(
        authority_id="demo-authority",
        contract_id=contract.contract_id,
        contract_digest=contract.contract_digest,
        approved_at="2026-01-01T00:00:00Z",
        nonce=f"approval-{scenario_id}",
        key=APPROVAL_KEYS["demo-authority"],
    )
    team_manifest = _team_manifest()
    team_digest = compute_team_manifest_digest(team_manifest)
    run_registry = RunNonceRegistry(scenario_root / "run-nonces.json")
    run_id = f"run-{scenario_id}"
    run_nonce = run_registry.issue(
        run_id=run_id,
        contract_digest=contract.contract_digest,
        candidate_digest=candidate_snapshot.digest,
        team_manifest_digest=team_digest,
        environment_digest=ENVIRONMENT_DIGEST,
        branch_attempt=1,
    )
    run = Run(
        run_id=run_id,
        contract_id=contract.contract_id,
        contract_digest=contract.contract_digest,
        candidate_id=f"candidate-{scenario_id}",
        candidate_digest=candidate_snapshot.digest,
        team_manifest_digest=team_digest,
        run_nonce=run_nonce,
        branch_attempt=1,
        environment_digest=ENVIRONMENT_DIGEST,
    )
    whitebox = _evidence(
        root=evidence_source,
        run=run,
        role=Role.WHITEBOX,
        agent_id="whitebox",
        evidence_id=f"evidence-whitebox-{scenario_id}",
        filename="privacy-scan.txt",
        probe=whitebox_probe,
        passed=passed,
    )
    journey = _evidence(
        root=evidence_source,
        run=run,
        role=Role.JOURNEY,
        agent_id="journey",
        evidence_id=f"evidence-journey-{scenario_id}",
        filename="recipient-check.txt",
        probe=journey_probe,
        passed=passed,
    )
    evidence = (whitebox, journey)
    manifests = _output_manifests(run=run, whitebox=whitebox, journey=journey)
    events = _events(
        path=scenario_root / "events.jsonl",
        run=run,
        manifests=manifests,
    )
    evidence_snapshot = create_sealed_snapshot(evidence_source, evidence_store)
    result = evaluate_gate(
        run=run,
        contract=contract,
        contract_approval=approval,
        team_manifest=team_manifest,
        output_manifests=manifests,
        evidence=evidence,
        findings=(),
        challenges=(),
        events=events,
        candidate_root=candidate_snapshot.path,
        evidence_root=evidence_snapshot.path,
        trusted_candidate_store=candidate_store,
        trusted_evidence_store=evidence_store,
        trusted_team_manifest_digest=team_digest,
        approval_keys=APPROVAL_KEYS,
        agent_keys=AGENT_KEYS,
        trusted_runner_keys=RUNNER_KEYS,
        run_nonce_registry=run_registry,
        gate_id="demo-gate",
        gate_signing_key=GATE_KEY,
    )
    if not verify_gate_result(result, GATE_KEY):
        raise RuntimeError(f"{scenario_id}: gate result signature did not verify")
    return {
        "scenario": scenario_id,
        "outcome": result.outcome.value,
        "reason_codes": list(result.reason_codes),
        "result_verified": True,
    }


def _make_removable(root: Path) -> None:
    if not root.exists():
        return
    for directory, directory_names, file_names in os.walk(root, topdown=True):
        directory_path = Path(directory)
        directory_path.chmod(
            stat.S_IMODE(directory_path.lstat().st_mode) | stat.S_IRWXU
        )
        for name in directory_names:
            path = directory_path / name
            if not path.is_symlink():
                path.chmod(stat.S_IMODE(path.lstat().st_mode) | stat.S_IRWXU)
        for name in file_names:
            path = directory_path / name
            if not path.is_symlink():
                path.chmod(stat.S_IMODE(path.lstat().st_mode) | stat.S_IWUSR)


def run_demo() -> list[dict[str, object]]:
    clean_report = "# Delivery report\n\nStatus: ready for recipient review.\n"
    synthetic_path = "/" + "/".join(
        ("Users", "demo", "Documents", "private-source.csv")
    )
    leaky_report = (
        "# Delivery report\n\n"
        "Status: ready for recipient review.\n\n"
        f"Source file: {synthetic_path}\n"
    )
    corrected_report = (
        "# Delivery report\n\n"
        "Status: ready for recipient review.\n\n"
        "Source file: recipient-data/source.csv\n"
    )

    temporary = tempfile.TemporaryDirectory(prefix="proofrail-five-minute-")
    root = Path(temporary.name)
    try:
        results = [
            _run_scenario(root, "clean", clean_report),
            _run_scenario(root, "local-path-leak", leaky_report),
            _run_scenario(root, "corrected", corrected_report),
        ]
    finally:
        _make_removable(root)
        temporary.cleanup()

    observed = tuple(Decision(item["outcome"]) for item in results)
    if observed != EXPECTED_OUTCOMES:
        raise RuntimeError(
            "unexpected demo outcomes: "
            + " -> ".join(item.value for item in observed)
        )
    if "MANDATORY_PROBE_FAILED" not in results[1]["reason_codes"]:
        raise RuntimeError("blocked scenario did not report MANDATORY_PROBE_FAILED")
    return results


def _print_human(results: list[dict[str, object]]) -> None:
    labels = (
        "1. Clean candidate",
        "2. Introduce local-path leak",
        "3. Correct candidate",
    )
    print("ProofRail five-minute gate")
    for label, result in zip(labels, results):
        reasons = ", ".join(str(item) for item in result["reason_codes"])
        print(f"{label}: {result['outcome']}")
        print(f"   reasons: {reasons}")
    print("All three signed gate results verified.")
    print(
        "READY_FOR_HUMAN_APPROVAL pauses for a separate human decision; "
        "it does not release anything."
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit a machine-readable result instead of the guided summary",
    )
    args = parser.parse_args()
    results = run_demo()
    if args.json:
        print(
            json.dumps(
                {
                    "demo": "ProofRail five-minute gate",
                    "results": results,
                    "all_results_verified": True,
                    "human_approval_still_required": True,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        _print_human(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
