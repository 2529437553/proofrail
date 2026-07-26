from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
import os
import shutil
from pathlib import Path
from unittest.mock import patch

from proofrail.bindings import (
    compute_contract_digest,
    compute_team_manifest_digest,
    make_contract_approval,
    make_output_manifest,
)
from proofrail.digests import sha256_bytes, sha256_file, sha256_tree
from proofrail.gate import evaluate_gate
from proofrail.ledger import EventLedger
from proofrail.models import (
    AgentIdentity,
    BranchStatus,
    Challenge,
    ChallengeStatus,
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
    Finding,
    FindingStatus,
    InputBinding,
    MeasurementType,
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
from proofrail.run_registry import RunNonceRegistry
from proofrail.results import verify_gate_result
from proofrail.snapshot import SnapshotError, create_sealed_snapshot
import proofrail.gate as gate_module


class GateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.candidate_source = self.root / "candidate-source"
        self.candidate_store = self.root / "candidate-store"
        self.evidence_root = self.root / "evidence"
        self.evidence_store = self.root / "evidence-store"
        self.candidate_source.mkdir()
        self.candidate_store.mkdir()
        self.evidence_root.mkdir()
        self.evidence_store.mkdir()
        (self.candidate_source / "app.py").write_text(
            "print('ok')\n", encoding="utf-8"
        )
        sealed = create_sealed_snapshot(self.candidate_source, self.candidate_store)
        self.candidate_root = sealed.path

        self.agent_keys = {
            "manager": b"manager-test-key",
            "contract": b"contract-test-key",
            "whitebox": b"whitebox-test-key",
            "journey": b"journey-test-key",
            "challenger": b"challenger-test-key",
        }
        self.approval_keys = {"test-authority": b"approval-test-key"}
        self.runner_keys = {
            "whitebox-runner": b"whitebox-runner-test-key",
            "journey-runner": b"journey-runner-test-key",
        }
        self.gate_id = "gate-test"
        self.gate_key = b"gate-result-test-key"
        self.team_manifest = TeamManifest(
            manager_id="manager",
            agents=(
                AgentIdentity("manager", Role.MANAGER, "manager"),
                AgentIdentity("contract", Role.CONTRACT, "contract"),
                AgentIdentity("whitebox", Role.WHITEBOX, "whitebox"),
                AgentIdentity("journey", Role.JOURNEY, "journey"),
                AgentIdentity("challenger", Role.CHALLENGER, "challenger"),
            ),
        )
        self.team_digest = compute_team_manifest_digest(self.team_manifest)

        self.environment_digest = sha256_bytes(b"environment-v1")
        self.whitebox_probe = ProbeSpec(
            probe_id="P-W",
            criterion_id="C-1",
            verifier_role=Role.WHITEBOX,
            evidence_kind="command_log",
            runner_id="whitebox-runner",
            runner_version="1.0",
            runner_binary_digest=sha256_bytes(b"whitebox-runner-v1"),
            argv=("proofrail-probe", "fresh-start-whitebox"),
            cwd_rel=".",
            timeout_seconds=30,
            environment_policy_digest=sha256_bytes(b"offline-clean-env"),
            input_bindings=(
                InputBinding("candidate", sealed.digest),
            ),
            comparator=ComparatorSpec(
                measurement_name="passed",
                operator=ComparatorOperator.EQUALS,
                expected_type=MeasurementType.BOOLEAN,
                expected_value=True,
            ),
            required_artifact_kinds=("command_log",),
        )
        self.journey_probe = ProbeSpec(
            probe_id="P-J",
            criterion_id="C-1",
            verifier_role=Role.JOURNEY,
            evidence_kind="journey_step",
            runner_id="journey-runner",
            runner_version="1.0",
            runner_binary_digest=sha256_bytes(b"journey-runner-v1"),
            argv=("proofrail-probe", "fresh-start-journey"),
            cwd_rel=".",
            timeout_seconds=30,
            environment_policy_digest=sha256_bytes(b"offline-clean-env"),
            input_bindings=(
                InputBinding("candidate", sealed.digest),
            ),
            comparator=ComparatorSpec(
                measurement_name="passed",
                operator=ComparatorOperator.EQUALS,
                expected_type=MeasurementType.BOOLEAN,
                expected_value=True,
            ),
            required_artifact_kinds=("journey_step",),
        )
        unsigned_contract = Contract(
            contract_id="contract-1",
            contract_digest="",
            approved=True,
            criteria=(
                Criterion(
                    criterion_id="C-1",
                    statement="Candidate starts and completes the fresh-user journey",
                    severity_on_fail=Severity.CRITICAL,
                    evidence_requirements=(
                        EvidenceRequirement(
                            Role.WHITEBOX, ("command_log",), ("P-W",)
                        ),
                        EvidenceRequirement(
                            Role.JOURNEY, ("journey_step",), ("P-J",)
                        ),
                    ),
                ),
            ),
            probes=(self.whitebox_probe, self.journey_probe),
        )
        self.contract = replace(
            unsigned_contract,
            contract_digest=compute_contract_digest(unsigned_contract),
        )
        self.contract_approval = make_contract_approval(
            authority_id="test-authority",
            contract_id=self.contract.contract_id,
            contract_digest=self.contract.contract_digest,
            approved_at="2026-07-23T00:00:00Z",
            nonce="approval-1",
            key=self.approval_keys["test-authority"],
        )
        self.run_registry = RunNonceRegistry(self.root / "run-nonces.json")
        run_id = "run-1"
        branch_attempt = 1
        candidate_digest = sealed.digest
        run_nonce = self.run_registry.issue(
            run_id=run_id,
            contract_digest=self.contract.contract_digest,
            candidate_digest=candidate_digest,
            team_manifest_digest=self.team_digest,
            environment_digest=self.environment_digest,
            branch_attempt=branch_attempt,
        )
        self.run = Run(
            run_id=run_id,
            contract_id=self.contract.contract_id,
            contract_digest=self.contract.contract_digest,
            candidate_id="candidate-1",
            candidate_digest=candidate_digest,
            team_manifest_digest=self.team_digest,
            run_nonce=run_nonce,
            branch_attempt=branch_attempt,
            environment_digest=self.environment_digest,
        )
        self.whitebox_evidence = self.make_evidence(
            evidence_id="E-W",
            role=Role.WHITEBOX,
            agent_id="whitebox",
            kind="command_log",
            filename="check.log",
        )
        self.journey_evidence = self.make_evidence(
            evidence_id="E-J",
            role=Role.JOURNEY,
            agent_id="journey",
            kind="journey_step",
            filename="journey.log",
        )
        self.evidence = (self.whitebox_evidence, self.journey_evidence)
        self.output_manifests, self.events = self.build_outputs_and_events(
            evidence=self.evidence,
            findings=(),
            challenges=(),
        )

    def tearDown(self) -> None:
        for directory, directory_names, file_names in os.walk(self.root, topdown=True):
            directory_path = Path(directory)
            directory_path.chmod(directory_path.stat().st_mode | 0o700)
            for name in directory_names:
                path = directory_path / name
                if not path.is_symlink():
                    path.chmod(path.stat().st_mode | 0o700)
            for name in file_names:
                path = directory_path / name
                if not path.is_symlink():
                    path.chmod(path.stat().st_mode | 0o600)
        self.temp.cleanup()

    def make_evidence(
        self,
        *,
        evidence_id: str,
        role: Role,
        agent_id: str,
        kind: str,
        filename: str,
        outcome: EvidenceOutcome = EvidenceOutcome.PASS,
        assertion_passed: bool = True,
        attempt: int = 1,
        environment_digest: str | None = None,
    ) -> Evidence:
        environment_digest = environment_digest or self.environment_digest
        locator = f"runs/{self.run.run_id}/{role.value}/{agent_id}/attempt-{attempt}/{filename}" if hasattr(self, "run") else f"runs/run-1/{role.value}/{agent_id}/attempt-{attempt}/{filename}"
        path = self.evidence_root / locator
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{evidence_id}: {outcome.value}\n", encoding="utf-8")
        candidate_digest = self.run.candidate_digest
        contract_digest = self.contract.contract_digest
        probe = self.whitebox_probe if role is Role.WHITEBOX else self.journey_probe
        unsigned = Evidence(
            evidence_id=evidence_id,
            run_id="run-1",
            run_nonce=self.run.run_nonce,
            branch_attempt=attempt,
            environment_digest=environment_digest,
            producer_agent=agent_id,
            producer_role=role,
            contract_digest=contract_digest,
            candidate_digest=candidate_digest,
            criterion_ids=("C-1",),
            kind=kind,
            probe_id=probe.probe_id,
            probe_spec_digest=compute_probe_spec_digest(probe),
            runner_id=probe.runner_id,
            runner_binary_digest=probe.runner_binary_digest,
            invocation_digest=compute_invocation_digest(probe),
            execution_status=ExecutionStatus.EXECUTED,
            measurement_name="passed",
            measurement_value=outcome is EvidenceOutcome.PASS,
            outcome=outcome,
            assertions=(
                EvidenceAssertion(
                    assertion_id=f"A-{evidence_id}",
                    passed=assertion_passed,
                    expected="check passes",
                    observed="check passes" if assertion_passed else "check fails",
                ),
            ),
            locator=locator,
            content_digest=sha256_file(path),
            capture_method=probe.runner_id,
            tool_version=probe.runner_version,
            replay="python -m unittest",
            runner_receipt_mac="",
        )
        return sign_runner_receipt(unsigned, self.runner_keys[probe.runner_id])

    def build_outputs_and_events(
        self,
        *,
        evidence,
        findings,
        challenges,
        whitebox_manifest_evidence=None,
        journey_manifest_evidence=None,
    ):
        whitebox_evidence = (
            tuple(
                item
                for item in evidence
                if item.producer_role is Role.WHITEBOX
            )
            if whitebox_manifest_evidence is None
            else tuple(whitebox_manifest_evidence)
        )
        journey_evidence = (
            tuple(
                item
                for item in evidence
                if item.producer_role is Role.JOURNEY
            )
            if journey_manifest_evidence is None
            else tuple(journey_manifest_evidence)
        )
        whitebox_findings = tuple(findings)
        whitebox_manifest = make_output_manifest(
            manifest_id="M-W",
            run_id=self.run.run_id,
            run_nonce=self.run.run_nonce,
            contract_digest=self.run.contract_digest,
            candidate_digest=self.run.candidate_digest,
            agent_id="whitebox",
            role=Role.WHITEBOX,
            branch_attempt=1,
            environment_digest=sha256_bytes(b"environment-v1"),
            status=BranchStatus.COMPLETE,
            evidence=whitebox_evidence,
            findings=whitebox_findings,
            key=self.agent_keys["whitebox"],
        )
        journey_manifest = make_output_manifest(
            manifest_id="M-J",
            run_id=self.run.run_id,
            run_nonce=self.run.run_nonce,
            contract_digest=self.run.contract_digest,
            candidate_digest=self.run.candidate_digest,
            agent_id="journey",
            role=Role.JOURNEY,
            branch_attempt=1,
            environment_digest=sha256_bytes(b"environment-v1"),
            status=BranchStatus.COMPLETE,
            evidence=journey_evidence,
            key=self.agent_keys["journey"],
        )
        challenger_manifest = make_output_manifest(
            manifest_id="M-C",
            run_id=self.run.run_id,
            run_nonce=self.run.run_nonce,
            contract_digest=self.run.contract_digest,
            candidate_digest=self.run.candidate_digest,
            agent_id="challenger",
            role=Role.CHALLENGER,
            branch_attempt=1,
            environment_digest=sha256_bytes(b"environment-v1"),
            status=BranchStatus.COMPLETE,
            challenges=challenges,
            input_manifest_digests=(
                whitebox_manifest.manifest_digest,
                journey_manifest.manifest_digest,
            ),
            key=self.agent_keys["challenger"],
        )
        manifests = (whitebox_manifest, journey_manifest, challenger_manifest)
        ledger_path = self.root / "events-current.jsonl"
        ledger_path.unlink(missing_ok=True)
        ledger = EventLedger(ledger_path)
        common = {
            "run_id": self.run.run_id,
            "run_nonce": self.run.run_nonce,
            "contract_digest": self.run.contract_digest,
            "candidate_digest": self.run.candidate_digest,
            "status": "complete",
        }
        ledger.append(
            {
                **common,
                "event_type": "candidate_sealed",
                "actor_id": "manager",
                "actor_role": Role.MANAGER.value,
            },
            signing_key=self.agent_keys["manager"],
        )
        for event_type, actor_id, role, manifest in (
            ("whitebox_completed", "whitebox", Role.WHITEBOX, whitebox_manifest),
            ("journey_completed", "journey", Role.JOURNEY, journey_manifest),
            ("challenge_completed", "challenger", Role.CHALLENGER, challenger_manifest),
        ):
            ledger.append(
                {
                    **common,
                    "event_type": event_type,
                    "actor_id": actor_id,
                    "actor_role": role.value,
                    "output_manifest_digest": manifest.manifest_digest,
                },
                signing_key=self.agent_keys[actor_id],
            )
        return manifests, tuple(ledger.read())

    def evaluate(self, **overrides):
        sealed_evidence = create_sealed_snapshot(
            self.evidence_root, self.evidence_store
        )
        arguments = {
            "run": self.run,
            "contract": self.contract,
            "contract_approval": self.contract_approval,
            "team_manifest": self.team_manifest,
            "output_manifests": self.output_manifests,
            "evidence": self.evidence,
            "findings": (),
            "challenges": (),
            "events": self.events,
            "candidate_root": self.candidate_root,
            "evidence_root": sealed_evidence.path,
            "trusted_candidate_store": self.candidate_store,
            "trusted_evidence_store": self.evidence_store,
            "trusted_team_manifest_digest": self.team_digest,
            "approval_keys": self.approval_keys,
            "agent_keys": self.agent_keys,
            "trusted_runner_keys": self.runner_keys,
            "run_nonce_registry": self.run_registry,
            "gate_id": self.gate_id,
            "gate_signing_key": self.gate_key,
        }
        arguments.update(overrides)
        return evaluate_gate(**arguments)

    def test_ready_requires_attested_current_independent_evidence(self) -> None:
        result = self.evaluate()
        self.assertEqual(result.outcome, Decision.READY_FOR_HUMAN_APPROVAL)
        self.assertEqual(result.reason_codes, ("ALL_MANDATORY_EVIDENCE_VALID",))
        self.assertEqual(result.run_id, self.run.run_id)
        self.assertEqual(result.candidate_digest, self.run.candidate_digest)
        self.assertTrue(result.evidence_digest.startswith("sha256:"))
        self.assertEqual(len(result.output_manifest_digests), 3)
        self.assertTrue(verify_gate_result(result, self.gate_key))

    def test_gate_result_tampering_is_detected(self) -> None:
        result = self.evaluate()
        tampered = replace(result, candidate_digest=sha256_bytes(b"other-candidate"))
        self.assertFalse(verify_gate_result(tampered, self.gate_key))

    def test_contract_content_change_with_old_digest_blocks(self) -> None:
        changed = replace(
            self.contract,
            criteria=(replace(self.contract.criteria[0], statement="weakened promise"),),
        )
        result = self.evaluate(contract=changed)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("CONTRACT_CONTENT_DIGEST_MISMATCH", result.reason_codes)

    def test_requirement_kinds_must_exactly_match_bound_probes(self) -> None:
        criterion = self.contract.criteria[0]
        broadened_whitebox = replace(
            criterion.evidence_requirements[0],
            kinds=("command_log", "screenshot"),
        )
        changed_unsigned = replace(
            self.contract,
            contract_digest="",
            criteria=(
                replace(
                    criterion,
                    evidence_requirements=(
                        broadened_whitebox,
                        criterion.evidence_requirements[1],
                    ),
                ),
            ),
        )
        changed = replace(
            changed_unsigned,
            contract_digest=compute_contract_digest(changed_unsigned),
        )
        approval = make_contract_approval(
            authority_id="test-authority",
            contract_id=changed.contract_id,
            contract_digest=changed.contract_digest,
            approved_at="2026-07-23T00:00:00Z",
            nonce="broadened-kinds",
            key=self.approval_keys["test-authority"],
        )
        result = self.evaluate(
            contract=changed,
            contract_approval=approval,
            run=replace(self.run, contract_digest=changed.contract_digest),
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("CONTRACT_PROBE_KIND_SET_NOT_EXACT", result.reason_codes)

    def test_contract_cannot_omit_fresh_journey_probe(self) -> None:
        criterion = self.contract.criteria[0]
        changed_unsigned = replace(
            self.contract,
            contract_digest="",
            criteria=(
                replace(
                    criterion,
                    evidence_requirements=(criterion.evidence_requirements[0],),
                ),
            ),
            probes=(self.whitebox_probe,),
        )
        changed = replace(
            changed_unsigned,
            contract_digest=compute_contract_digest(changed_unsigned),
        )
        approval = make_contract_approval(
            authority_id="test-authority",
            contract_id=changed.contract_id,
            contract_digest=changed.contract_digest,
            approved_at="2026-07-23T00:00:00Z",
            nonce="no-journey",
            key=self.approval_keys["test-authority"],
        )
        result = self.evaluate(
            contract=changed,
            contract_approval=approval,
            run=replace(self.run, contract_digest=changed.contract_digest),
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("CONTRACT_REQUIRED_VERIFIER_SET_INVALID", result.reason_codes)

    def test_candidate_change_after_seal_blocks(self) -> None:
        candidate = self.candidate_root / "app.py"
        candidate.chmod(candidate.stat().st_mode | 0o200)
        candidate.write_text("print('changed')\n", encoding="utf-8")
        result = self.evaluate()
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("CANDIDATE_SNAPSHOT_INVALID", result.reason_codes)

    def test_unsealed_evidence_root_blocks(self) -> None:
        result = self.evaluate(evidence_root=self.evidence_root)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("EVIDENCE_SNAPSHOT_INVALID", result.reason_codes)

    def test_evidence_snapshot_is_rechecked_immediately_before_result(self) -> None:
        original = gate_module.sha256_file
        calls = 0

        def hash_then_remove(path: Path) -> str:
            nonlocal calls
            digest = original(path)
            calls += 1
            if calls == 2:
                snapshot_root = path
                while snapshot_root.parent != self.evidence_store.resolve():
                    snapshot_root = snapshot_root.parent
                for directory, directory_names, file_names in os.walk(
                    snapshot_root, topdown=True
                ):
                    directory_path = Path(directory)
                    directory_path.chmod(directory_path.stat().st_mode | 0o700)
                    for name in directory_names:
                        child = directory_path / name
                        child.chmod(child.stat().st_mode | 0o700)
                    for name in file_names:
                        child = directory_path / name
                        child.chmod(child.stat().st_mode | 0o600)
                shutil.rmtree(snapshot_root)
            return digest

        with patch.object(gate_module, "sha256_file", side_effect=hash_then_remove):
            result = self.evaluate()
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn(
            "EVIDENCE_SNAPSHOT_FINAL_RECHECK_FAILED", result.reason_codes
        )

    def test_failed_evidence_blocks_even_without_finding(self) -> None:
        failed = self.make_evidence(
            evidence_id="E-W",
            role=Role.WHITEBOX,
            agent_id="whitebox",
            kind="command_log",
            filename="failed.log",
            outcome=EvidenceOutcome.FAIL,
            assertion_passed=False,
        )
        evidence = (failed, self.journey_evidence)
        manifests, events = self.build_outputs_and_events(evidence=evidence, findings=(), challenges=())
        result = self.evaluate(evidence=evidence, output_manifests=manifests, events=events)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("MANDATORY_PROBE_FAILED", result.reason_codes)

    def test_pass_label_with_failed_assertion_blocks(self) -> None:
        inconsistent = self.make_evidence(
            evidence_id="E-W",
            role=Role.WHITEBOX,
            agent_id="whitebox",
            kind="command_log",
            filename="inconsistent.log",
            outcome=EvidenceOutcome.PASS,
            assertion_passed=False,
        )
        evidence = (inconsistent, self.journey_evidence)
        manifests, events = self.build_outputs_and_events(evidence=evidence, findings=(), challenges=())
        result = self.evaluate(evidence=evidence, output_manifests=manifests, events=events)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("EVIDENCE_OUTCOME_ASSERTION_MISMATCH", result.reason_codes)

    def test_agent_cannot_forge_trusted_runner_receipt(self) -> None:
        forged = replace(
            self.whitebox_evidence,
            runner_receipt_mac="hmac-sha256:" + "0" * 64,
        )
        evidence = (forged, self.journey_evidence)
        manifests, events = self.build_outputs_and_events(
            evidence=evidence, findings=(), challenges=()
        )
        result = self.evaluate(
            evidence=evidence, output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn(
            "RUNNER_RECEIPT_OR_PROBE_BINDING_INVALID", result.reason_codes
        )

    def test_gate_derives_failure_from_measurement_not_pass_label(self) -> None:
        inconsistent = replace(
            self.whitebox_evidence,
            measurement_value=False,
            outcome=EvidenceOutcome.PASS,
        )
        inconsistent = sign_runner_receipt(
            inconsistent, self.runner_keys["whitebox-runner"]
        )
        evidence = (inconsistent, self.journey_evidence)
        manifests, events = self.build_outputs_and_events(
            evidence=evidence, findings=(), challenges=()
        )
        result = self.evaluate(
            evidence=evidence, output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("EVIDENCE_DERIVED_OUTCOME_MISMATCH", result.reason_codes)
        self.assertIn("MANDATORY_PROBE_FAILED", result.reason_codes)

    def test_tool_error_never_produces_mandatory_coverage(self) -> None:
        assertion = replace(
            self.whitebox_evidence.assertions[0],
            passed=False,
            observed="runner failed before measurement",
        )
        errored = replace(
            self.whitebox_evidence,
            execution_status=ExecutionStatus.TOOL_ERROR,
            measurement_value=False,
            outcome=EvidenceOutcome.ERROR,
            assertions=(assertion,),
        )
        errored = sign_runner_receipt(
            errored, self.runner_keys["whitebox-runner"]
        )
        evidence = (errored, self.journey_evidence)
        manifests, events = self.build_outputs_and_events(
            evidence=evidence, findings=(), challenges=()
        )
        result = self.evaluate(
            evidence=evidence, output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.NEEDS_HUMAN)
        self.assertIn("EVIDENCE_TOOL_OR_ENVIRONMENT_ERROR", result.reason_codes)
        self.assertIn("MANDATORY_EVIDENCE_MISSING", result.reason_codes)

    def test_string_fail_cannot_bypass_enum_and_become_pass(self) -> None:
        malformed = replace(self.whitebox_evidence, outcome="FAIL")
        evidence = (malformed, self.journey_evidence)
        manifests, events = self.build_outputs_and_events(
            evidence=evidence, findings=(), challenges=()
        )
        result = self.evaluate(
            evidence=evidence, output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("EVIDENCE_RUNTIME_SCHEMA_INVALID", result.reason_codes)

    def test_empty_replay_metadata_blocks(self) -> None:
        malformed = replace(self.whitebox_evidence, replay="")
        evidence = (malformed, self.journey_evidence)
        manifests, events = self.build_outputs_and_events(
            evidence=evidence, findings=(), challenges=()
        )
        result = self.evaluate(
            evidence=evidence, output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("EVIDENCE_SCHEMA_INVALID", result.reason_codes)

    def test_low_severity_cannot_downgrade_critical_contract(self) -> None:
        finding = Finding(
            finding_id="F-1",
            criterion_id="C-1",
            candidate_digest=self.run.candidate_digest,
            run_nonce=self.run.run_nonce,
            severity=Severity.LOW,
            claim="fresh install fails",
            expected="exit 0",
            actual="exit 1",
            evidence_refs=("E-W",),
            reproduction="run fresh install",
            status=FindingStatus.OPEN,
        )
        manifests, events = self.build_outputs_and_events(
            evidence=self.evidence,
            findings=(finding,),
            challenges=(),
        )
        result = self.evaluate(
            findings=(finding,), output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("F-1", result.blocking_findings)

    def test_fixed_without_reverification_still_blocks(self) -> None:
        finding = Finding(
            finding_id="F-1",
            criterion_id="C-1",
            candidate_digest=self.run.candidate_digest,
            run_nonce=self.run.run_nonce,
            severity=Severity.CRITICAL,
            claim="failure",
            expected="pass",
            actual="fail",
            evidence_refs=("E-W",),
            reproduction="replay",
            status=FindingStatus.FIXED,
        )
        manifests, events = self.build_outputs_and_events(
            evidence=self.evidence, findings=(finding,), challenges=()
        )
        result = self.evaluate(
            findings=(finding,), output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("OPEN_OR_UNVERIFIED_FINDING", result.reason_codes)

    def test_omitting_manifest_bound_finding_blocks(self) -> None:
        finding = Finding(
            finding_id="F-1",
            criterion_id="C-1",
            candidate_digest=self.run.candidate_digest,
            run_nonce=self.run.run_nonce,
            severity=Severity.CRITICAL,
            claim="failure",
            expected="pass",
            actual="fail",
            evidence_refs=("E-W",),
            reproduction="replay",
        )
        manifests, events = self.build_outputs_and_events(
            evidence=self.evidence, findings=(finding,), challenges=()
        )
        result = self.evaluate(findings=(), output_manifests=manifests, events=events)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("FINDING_OUTPUT_SET_MISMATCH", result.reason_codes)

    def test_empty_event_chain_blocks(self) -> None:
        result = self.evaluate(events=())
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("EVENT_CHAIN_EMPTY", result.reason_codes)

    def test_event_actor_tampering_blocks(self) -> None:
        tampered = [dict(item) for item in self.events]
        tampered[1]["actor_role"] = Role.MANAGER.value
        # Rebuilding only the public hash chain cannot forge the actor HMAC.
        for index, item in enumerate(tampered):
            item["seq"] = index + 1
        result = self.evaluate(events=tampered)
        self.assertEqual(result.outcome, Decision.BLOCKED)

    def test_old_attempt_evidence_blocks(self) -> None:
        old = replace(self.whitebox_evidence, branch_attempt=2)
        evidence = (old, self.journey_evidence)
        manifests, events = self.build_outputs_and_events(evidence=evidence, findings=(), challenges=())
        result = self.evaluate(evidence=evidence, output_manifests=manifests, events=events)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("EVIDENCE_BINDING_INVALID", result.reason_codes)

    def test_unresolved_challenge_needs_human(self) -> None:
        challenge = Challenge(
            challenge_id="CH-1",
            run_id=self.run.run_id,
            run_nonce=self.run.run_nonce,
            candidate_digest=self.run.candidate_digest,
            creator_agent="challenger",
            target_refs=("E-J",),
            reason="recovery is not covered",
            required_probe="run recovery path",
            status=ChallengeStatus.OPEN,
        )
        manifests, events = self.build_outputs_and_events(
            evidence=self.evidence, findings=(), challenges=(challenge,)
        )
        result = self.evaluate(
            challenges=(challenge,), output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.NEEDS_HUMAN)

    def test_resolved_challenge_without_resolution_evidence_needs_human(self) -> None:
        challenge = Challenge(
            challenge_id="CH-1",
            run_id=self.run.run_id,
            run_nonce=self.run.run_nonce,
            candidate_digest=self.run.candidate_digest,
            creator_agent="challenger",
            target_refs=("E-J",),
            reason="recovery is not covered",
            required_probe="run recovery path",
            status=ChallengeStatus.RESOLVED,
        )
        manifests, events = self.build_outputs_and_events(
            evidence=self.evidence, findings=(), challenges=(challenge,)
        )
        result = self.evaluate(
            challenges=(challenge,), output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.NEEDS_HUMAN)
        self.assertIn(
            "CHALLENGE_RESOLUTION_REQUIRES_TARGETED_RERUN", result.reason_codes
        )

    def test_resolved_challenge_with_unknown_target_blocks(self) -> None:
        challenge = Challenge(
            challenge_id="CH-1",
            run_id=self.run.run_id,
            run_nonce=self.run.run_nonce,
            candidate_digest=self.run.candidate_digest,
            creator_agent="challenger",
            target_refs=("does-not-exist",),
            reason="recovery is not covered",
            required_probe="run recovery path",
            status=ChallengeStatus.RESOLVED,
            resolution_evidence_refs=("E-W",),
        )
        manifests, events = self.build_outputs_and_events(
            evidence=self.evidence, findings=(), challenges=(challenge,)
        )
        result = self.evaluate(
            challenges=(challenge,), output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("CHALLENGE_TARGET_INVALID", result.reason_codes)

    def test_reverified_finding_without_current_pass_evidence_blocks(self) -> None:
        finding = Finding(
            finding_id="F-1",
            criterion_id="C-1",
            candidate_digest=self.run.candidate_digest,
            run_nonce=self.run.run_nonce,
            severity=Severity.CRITICAL,
            claim="failure",
            expected="pass",
            actual="fail",
            evidence_refs=("E-W",),
            reproduction="replay",
            status=FindingStatus.REVERIFIED,
        )
        manifests, events = self.build_outputs_and_events(
            evidence=self.evidence, findings=(finding,), challenges=()
        )
        result = self.evaluate(
            findings=(finding,), output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn(
            "FINDING_REVERIFICATION_REQUIRES_NEW_RUN", result.reason_codes
        )

    def test_reverified_finding_cannot_reuse_original_pass_evidence(self) -> None:
        finding = Finding(
            finding_id="F-1",
            criterion_id="C-1",
            candidate_digest=self.run.candidate_digest,
            run_nonce=self.run.run_nonce,
            severity=Severity.CRITICAL,
            claim="failure",
            expected="pass",
            actual="fail",
            evidence_refs=("E-W",),
            reproduction="replay",
            status=FindingStatus.REVERIFIED,
            reverification_evidence_refs=("E-W",),
        )
        manifests, events = self.build_outputs_and_events(
            evidence=self.evidence, findings=(finding,), challenges=()
        )
        result = self.evaluate(
            findings=(finding,), output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn(
            "FINDING_REVERIFICATION_REQUIRES_NEW_RUN", result.reason_codes
        )

    def test_unknown_signed_event_blocks(self) -> None:
        ledger_path = self.root / "events-unknown.jsonl"
        ledger = EventLedger(ledger_path)
        for record in self.events:
            payload = {
                key: value
                for key, value in record.items()
                if key not in {"seq", "previous_event_hash", "actor_mac", "event_hash"}
            }
            ledger.append(payload, signing_key=self.agent_keys[record["actor_id"]])
        ledger.append(
            {
                "run_id": self.run.run_id,
                "run_nonce": self.run.run_nonce,
                "contract_digest": self.run.contract_digest,
                "candidate_digest": self.run.candidate_digest,
                "status": "failed",
                "event_type": "verification_failed",
                "actor_id": "manager",
                "actor_role": Role.MANAGER.value,
            },
            signing_key=self.agent_keys["manager"],
        )
        result = self.evaluate(events=tuple(ledger.read()))
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("EVENT_TYPE_NOT_ALLOWED", result.reason_codes)

    def test_contract_approval_tampering_blocks(self) -> None:
        tampered = replace(self.contract_approval, nonce="changed-after-signing")
        result = self.evaluate(contract_approval=tampered)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("CONTRACT_APPROVAL_INVALID", result.reason_codes)

    def test_contract_agent_cannot_approve_its_own_contract(self) -> None:
        reused_key = self.agent_keys["contract"]
        approval = make_contract_approval(
            authority_id="test-authority",
            contract_id=self.contract.contract_id,
            contract_digest=self.contract.contract_digest,
            approved_at="2026-07-23T00:00:00Z",
            nonce="self-approved",
            key=reused_key,
        )
        result = self.evaluate(
            contract_approval=approval,
            approval_keys={"test-authority": reused_key},
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("APPROVAL_AUTHORITY_KEY_NOT_INDEPENDENT", result.reason_codes)

    def test_output_manifest_tampering_blocks(self) -> None:
        tampered = replace(
            self.output_manifests[0],
            environment_digest=sha256_bytes(b"forged-environment"),
        )
        result = self.evaluate(
            output_manifests=(tampered, *self.output_manifests[1:])
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("OUTPUT_MANIFEST_ATTESTATION_INVALID", result.reason_codes)

    def test_wrong_role_evidence_path_blocks(self) -> None:
        wrong_locator = "runs/run-1/journey/journey/attempt-1/borrowed.log"
        wrong_path = self.evidence_root / wrong_locator
        wrong_path.parent.mkdir(parents=True, exist_ok=True)
        wrong_path.write_text("borrowed\n", encoding="utf-8")
        wrong = replace(
            self.whitebox_evidence,
            locator=wrong_locator,
            content_digest=sha256_file(wrong_path),
        )
        evidence = (wrong, self.journey_evidence)
        manifests, events = self.build_outputs_and_events(
            evidence=evidence, findings=(), challenges=()
        )
        result = self.evaluate(
            evidence=evidence, output_manifests=manifests, events=events
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("EVIDENCE_ROLE_PATH_INVALID", result.reason_codes)

    def test_missing_output_role_blocks(self) -> None:
        result = self.evaluate(output_manifests=self.output_manifests[:2])
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("OUTPUT_MANIFEST_ROLE_SET_INVALID", result.reason_codes)

    def test_agent_roles_cannot_share_attestation_key(self) -> None:
        reused = dict(self.agent_keys)
        reused["journey"] = reused["whitebox"]
        result = self.evaluate(agent_keys=reused)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("TEAM_AGENT_ATTESTATION_KEY_REUSED", result.reason_codes)

    def test_runner_key_must_be_independent_from_agent_keys(self) -> None:
        runner_keys = dict(self.runner_keys)
        runner_keys["whitebox-runner"] = self.agent_keys["whitebox"]
        result = self.evaluate(trusted_runner_keys=runner_keys)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("RUNNER_ATTESTATION_KEY_NOT_INDEPENDENT", result.reason_codes)

    def test_unused_runner_key_must_be_independent_from_approval_keys(self) -> None:
        runner_keys = dict(self.runner_keys)
        runner_keys["unused-runner"] = self.approval_keys["test-authority"]
        result = self.evaluate(trusted_runner_keys=runner_keys)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn(
            "APPROVAL_AUTHORITY_KEY_NOT_INDEPENDENT",
            result.reason_codes,
        )

    def test_verifier_cannot_borrow_another_manifest_evidence(self) -> None:
        manifests, events = self.build_outputs_and_events(
            evidence=self.evidence,
            findings=(),
            challenges=(),
            whitebox_manifest_evidence=self.evidence,
            journey_manifest_evidence=(),
        )
        result = self.evaluate(output_manifests=manifests, events=events)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn(
            "VERIFIER_EVIDENCE_BINDING_SET_INVALID",
            result.reason_codes,
        )
        self.assertIn(
            "EVIDENCE_MANIFEST_PRODUCER_MISMATCH",
            result.reason_codes,
        )
        self.assertIn(self.journey_evidence.evidence_id, result.invalid_evidence)

    def test_challenger_must_bind_exact_verifier_manifests(self) -> None:
        challenger = make_output_manifest(
            manifest_id="M-C",
            run_id=self.run.run_id,
            run_nonce=self.run.run_nonce,
            contract_digest=self.run.contract_digest,
            candidate_digest=self.run.candidate_digest,
            agent_id="challenger",
            role=Role.CHALLENGER,
            branch_attempt=self.run.branch_attempt,
            environment_digest=self.run.environment_digest,
            status=BranchStatus.COMPLETE,
            key=self.agent_keys["challenger"],
        )
        result = self.evaluate(
            output_manifests=(
                self.output_manifests[0],
                self.output_manifests[1],
                challenger,
            )
        )
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn(
            "CHALLENGER_INPUT_MANIFEST_SET_MISMATCH", result.reason_codes
        )

    def test_run_nonce_is_single_use(self) -> None:
        first = self.evaluate()
        second = self.evaluate()
        self.assertEqual(first.outcome, Decision.READY_FOR_HUMAN_APPROVAL)
        self.assertEqual(second.outcome, Decision.BLOCKED)
        self.assertIn(
            "RUN_NONCE_UNKNOWN_MISMATCH_OR_REPLAYED", second.reason_codes
        )

    def test_required_completion_event_with_failed_status_blocks(self) -> None:
        ledger_path = self.root / "events-failed-status.jsonl"
        ledger = EventLedger(ledger_path)
        common = {
            "run_id": self.run.run_id,
            "run_nonce": self.run.run_nonce,
            "contract_digest": self.run.contract_digest,
            "candidate_digest": self.run.candidate_digest,
        }
        ledger.append(
            {
                **common,
                "event_type": "candidate_sealed",
                "actor_id": "manager",
                "actor_role": Role.MANAGER.value,
                "status": "complete",
            },
            signing_key=self.agent_keys["manager"],
        )
        for event_type, actor_id, role, manifest, status in (
            ("whitebox_completed", "whitebox", Role.WHITEBOX, self.output_manifests[0], "failed"),
            ("journey_completed", "journey", Role.JOURNEY, self.output_manifests[1], "complete"),
            ("challenge_completed", "challenger", Role.CHALLENGER, self.output_manifests[2], "complete"),
        ):
            ledger.append(
                {
                    **common,
                    "event_type": event_type,
                    "actor_id": actor_id,
                    "actor_role": role.value,
                    "status": status,
                    "output_manifest_digest": manifest.manifest_digest,
                },
                signing_key=self.agent_keys[actor_id],
            )
        result = self.evaluate(events=tuple(ledger.read()))
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("REQUIRED_EVENT_STATUS_INVALID", result.reason_codes)

    def test_empty_contract_blocks(self) -> None:
        empty_unsigned = Contract(
            contract_id="empty",
            contract_digest="",
            approved=True,
            criteria=(),
        )
        empty = replace(
            empty_unsigned,
            contract_digest=compute_contract_digest(empty_unsigned),
        )
        approval = make_contract_approval(
            authority_id="test-authority",
            contract_id=empty.contract_id,
            contract_digest=empty.contract_digest,
            approved_at="2026-07-23T00:00:00Z",
            nonce="empty",
            key=self.approval_keys["test-authority"],
        )
        run = replace(
            self.run,
            contract_id=empty.contract_id,
            contract_digest=empty.contract_digest,
        )
        result = self.evaluate(run=run, contract=empty, contract_approval=approval)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("CONTRACT_HAS_NO_CRITERIA", result.reason_codes)

    def test_all_optional_contract_blocks(self) -> None:
        optional_unsigned = replace(
            self.contract,
            contract_digest="",
            criteria=(replace(self.contract.criteria[0], mandatory=False),),
        )
        optional = replace(
            optional_unsigned,
            contract_digest=compute_contract_digest(optional_unsigned),
        )
        approval = make_contract_approval(
            authority_id="test-authority",
            contract_id=optional.contract_id,
            contract_digest=optional.contract_digest,
            approved_at="2026-07-23T00:00:00Z",
            nonce="optional",
            key=self.approval_keys["test-authority"],
        )
        run = replace(self.run, contract_digest=optional.contract_digest)
        result = self.evaluate(run=run, contract=optional, contract_approval=approval)
        self.assertEqual(result.outcome, Decision.BLOCKED)
        self.assertIn("CONTRACT_HAS_NO_MANDATORY_CRITERION", result.reason_codes)


if __name__ == "__main__":
    unittest.main()
