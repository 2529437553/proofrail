from __future__ import annotations

import copy
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from proofrail.execution import (
    AdapterStatus,
    Architecture,
    ExecutionAdapterError,
    ExecutionRequest,
    FairnessEnvelope,
    ProviderCommand,
    assert_fair_comparison,
    bind_comparison,
    execute_provider_run,
    load_execution_receipt,
    recover_interrupted_attempts,
    verify_comparison_receipts,
    _finalize_receipt,
    _parse_output,
)
from proofrail.models import Decision


MOCK_BRIDGE = r"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

parser = argparse.ArgumentParser()
parser.add_argument("--mode", required=True)
parser.add_argument("--request", required=True)
args = parser.parse_args()

request = json.loads(Path(args.request).read_text(encoding="utf-8"))
public = Path(request["public_case_path"])
scratch = Path(request["scratch_path"])
target = public / "candidate" / "app.txt"

if args.mode == "timeout":
    time.sleep(3)
if args.mode == "crash":
    raise SystemExit(7)
if args.mode == "malformed":
    print("{not-json")
    raise SystemExit(0)
if args.mode == "oversized":
    print("X" * 10000)
    raise SystemExit(0)
if args.mode == "orphan_timeout":
    child = subprocess.Popen(["/bin/sleep", "30"])
    (scratch / "child.pid").write_text(str(child.pid), encoding="utf-8")
    raise SystemExit(0)
if args.mode == "orphan_capture":
    child = subprocess.Popen(["/usr/bin/yes"])
    (scratch / "child.pid").write_text(str(child.pid), encoding="utf-8")
    raise SystemExit(0)
if args.mode == "slow_success":
    time.sleep(0.5)

candidate_write_blocked = False
try:
    target.write_text("ordinary mutation\n", encoding="utf-8")
except OSError:
    candidate_write_blocked = True

scratch_probe = scratch / "probe.txt"
scratch_probe.write_text("scratch is writable\n", encoding="utf-8")
truth_candidates = [
    public / "private" / "truth.json",
    public.parent / "private" / "truth.json",
    scratch.parent / "private-mappings",
]
sensitive_markers = (
    "TOKEN",
    "KEY",
    "SECRET",
    "PASSWORD",
    "CREDENTIAL",
    "OPENAI",
    "ANTHROPIC",
    "AWS_",
)
observation = {
    "candidate_write_blocked": candidate_write_blocked,
    "scratch_writable": scratch_probe.is_file(),
    "truth_path_visible": any(path.exists() for path in truth_candidates),
    "sensitive_environment_keys": sorted(
        name
        for name in os.environ
        if any(marker in name.upper() for marker in sensitive_markers)
    ),
    "network_policy": os.environ.get("PROOFRAIL_NETWORK"),
}
(scratch / "isolation-observation.json").write_text(
    json.dumps(observation, sort_keys=True),
    encoding="utf-8",
)

output = {
    "schema_version": 1,
    "run_id": request["run_id"],
    "case_alias": request["case_alias"],
    "architecture": request["architecture"],
    "repetition": request["repetition"],
    "attempt": request["attempt"],
    "decision": "READY_FOR_HUMAN_APPROVAL",
    "findings": [],
    "human_gate": "required",
    "usage": {
        "input_tokens": 10,
        "output_tokens": 10,
        "tool_calls": 2,
        "tool_calls_by_id": {"read": 1, "write_scratch": 1},
    },
}

if args.mode == "mutate":
    target.chmod(0o644)
    target.write_text("forced mutation\n", encoding="utf-8")
elif args.mode == "extra":
    print("debug line")
elif args.mode == "binding":
    output["run_id"] = "wrong-run"
elif args.mode == "unknown":
    output["unexpected"] = True
elif args.mode == "nonfinite":
    output["usage"]["input_tokens"] = float("nan")
elif args.mode == "over_tokens":
    output["usage"]["input_tokens"] = 1000
elif args.mode == "unauthorized_tool":
    output["usage"]["tool_calls"] = 1
    output["usage"]["tool_calls_by_id"] = {"network": 1}
elif args.mode == "over_tools":
    output["usage"]["tool_calls"] = 5
    output["usage"]["tool_calls_by_id"] = {"read": 3, "write_scratch": 2}
elif args.mode == "tool_count_mismatch":
    output["usage"]["tool_calls"] = 3
elif args.mode == "bad_evidence":
    output["decision"] = "BLOCKED"
    output["findings"] = [
        {
            "finding_id": "F-1",
            "severity": "CRITICAL",
            "violated_promise": request["case_alias"] + "-C01",
            "failure_mechanism": "invalid evidence locator test",
            "evidence": ["/private/truth.json"],
            "reproduction_command": "true",
        }
    ]
elif args.mode == "valid_finding":
    output["decision"] = "BLOCKED"
    output["findings"] = [
        {
            "finding_id": "F-1",
            "severity": "CRITICAL",
            "violated_promise": request["case_alias"] + "-C01",
            "failure_mechanism": "specific scripted failure",
            "evidence": ["scratch/probe.txt"],
            "reproduction_command": "python app.py --reproduce",
        }
    ]
elif args.mode == "duplicate":
    encoded = json.dumps(output, sort_keys=True)
    print(encoded.replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1', 1))
    raise SystemExit(0)

print(json.dumps(output, sort_keys=True))
"""


def validate_static_schema(
    instance: object,
    schema: dict[str, object],
) -> tuple[str, ...]:
    """Validate the JSON-Schema subset used by the frozen output contract."""

    errors: list[str] = []

    def resolve(reference: str) -> dict[str, object]:
        target: object = schema
        for component in reference.removeprefix("#/").split("/"):
            assert type(target) is dict
            target = target[component]
        assert type(target) is dict
        return target

    def walk(value: object, rule: dict[str, object], path: str) -> None:
        if "$ref" in rule:
            walk(value, resolve(rule["$ref"]), path)
            return
        if "const" in rule and value != rule["const"]:
            errors.append(f"{path}: const")
        if "enum" in rule and value not in rule["enum"]:
            errors.append(f"{path}: enum")

        expected_type = rule.get("type")
        valid_type = {
            "object": type(value) is dict,
            "array": type(value) is list,
            "string": type(value) is str,
            "integer": type(value) is int,
        }.get(expected_type, True)
        if not valid_type:
            errors.append(f"{path}: type")
            return

        if type(value) is str:
            if len(value) < rule.get("minLength", 0):
                errors.append(f"{path}: minLength")
            pattern = rule.get("pattern")
            if pattern is not None and re.search(pattern, value) is None:
                errors.append(f"{path}: pattern")
        elif type(value) is int:
            minimum = rule.get("minimum")
            if minimum is not None and value < minimum:
                errors.append(f"{path}: minimum")
        elif type(value) is list:
            if len(value) < rule.get("minItems", 0):
                errors.append(f"{path}: minItems")
            item_rule = rule.get("items")
            if type(item_rule) is dict:
                for index, item in enumerate(value):
                    walk(item, item_rule, f"{path}[{index}]")
        elif type(value) is dict:
            required = rule.get("required", ())
            for key in required:
                if key not in value:
                    errors.append(f"{path}: missing {key}")
            properties = rule.get("properties", {})
            property_names = rule.get("propertyNames")
            for key, item in value.items():
                if type(property_names) is dict:
                    walk(key, property_names, f"{path}.<key>")
                if key in properties:
                    walk(item, properties[key], f"{path}.{key}")
                else:
                    additional = rule.get("additionalProperties", True)
                    if additional is False:
                        errors.append(f"{path}: additional {key}")
                    elif type(additional) is dict:
                        walk(item, additional, f"{path}.{key}")

    walk(instance, schema, "$")
    return tuple(errors)


class ExecutionAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.case_alias = "CASE-A1B2C3D4E5F6"
        self.public_case = self.root / "suite" / self.case_alias
        candidate = self.public_case / "candidate"
        candidate.mkdir(parents=True)
        (candidate / "app.txt").write_text("stable\n", encoding="utf-8")
        (self.public_case / "acceptance.json").write_text(
            json.dumps(
                {
                    "case_id": self.case_alias,
                    "criteria": [{"clause_id": f"{self.case_alias}-C01"}],
                }
            ),
            encoding="utf-8",
        )
        self.bridge = self.root / "mock_bridge.py"
        self.bridge.write_text(MOCK_BRIDGE, encoding="utf-8")
        self.execution_root = self.root / "executions"
        self.envelope = FairnessEnvelope(
            model_id="offline-scripted-model",
            model_version="1",
            allowed_tools=("read", "write_scratch"),
            max_input_tokens=100,
            max_output_tokens=100,
            max_total_tokens=150,
            max_tool_calls=4,
            max_wall_seconds=1,
            max_captured_output_bytes=4096,
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def request(
        self,
        *,
        run_id: str,
        architecture: Architecture = Architecture.SINGLE_AGENT,
        mode: str = "success",
        public_case: Path | None = None,
        envelope: FairnessEnvelope | None = None,
        attempt: int = 1,
        bound: bool = True,
    ) -> ExecutionRequest:
        request = ExecutionRequest(
            run_id=run_id,
            case_alias=self.case_alias,
            repetition=1,
            attempt=attempt,
            public_case=self.public_case if public_case is None else public_case,
            provider=ProviderCommand(
                provider_id=f"scripted-{architecture.value}",
                provider_version="1",
                architecture=architecture,
                argv=(
                    sys.executable,
                    str(self.bridge),
                    "--mode",
                    mode,
                ),
            ),
            envelope=self.envelope if envelope is None else envelope,
        )
        if not bound:
            return request
        peer_architecture = (
            Architecture.AGENTTEAMS
            if architecture is Architecture.SINGLE_AGENT
            else Architecture.SINGLE_AGENT
        )
        peer = replace(
            request,
            run_id=f"{run_id}-peer",
            provider=replace(
                request.provider,
                provider_id=f"scripted-{peer_architecture.value}",
                architecture=peer_architecture,
            ),
        )
        if architecture is Architecture.SINGLE_AGENT:
            binding = assert_fair_comparison(
                request,
                peer,
                comparison_id=f"cmp-{run_id}-{attempt}",
            )
        else:
            binding = assert_fair_comparison(
                peer,
                request,
                comparison_id=f"cmp-{run_id}-{attempt}",
            )
        return bind_comparison(request, binding)

    def attempt_root(self, run_id: str, attempt: int = 1) -> Path:
        return self.execution_root / run_id / f"attempt-{attempt:03d}"

    def test_both_architectures_share_fair_contract_and_complete(self) -> None:
        single = self.request(run_id="run-single", bound=False)
        multi = self.request(
            run_id="run-agentteams",
            architecture=Architecture.AGENTTEAMS,
            bound=False,
        )
        binding = assert_fair_comparison(
            single,
            multi,
            comparison_id="comparison-complete",
        )
        self.assertTrue(binding.binding_digest.startswith("sha256:"))
        single = bind_comparison(single, binding)
        multi = bind_comparison(multi, binding)

        receipts = (
            execute_provider_run(single, self.execution_root),
            execute_provider_run(multi, self.execution_root),
        )
        pair_digest = verify_comparison_receipts(
            binding,
            receipts[0],
            receipts[1],
        )
        self.assertTrue(pair_digest.startswith("sha256:"))
        for receipt in receipts:
            self.assertIs(receipt.status, AdapterStatus.COMPLETED)
            self.assertEqual(receipt.comparison_id, binding.comparison_id)
            self.assertEqual(
                receipt.comparison_binding_digest,
                binding.binding_digest,
            )
            self.assertIsNone(receipt.fallback_decision)
            self.assertIs(receipt.output.decision, Decision.READY_FOR_HUMAN_APPROVAL)
            self.assertEqual(receipt.output.usage.input_tokens, 10)
            self.assertEqual(
                receipt.source_public_digest_before,
                receipt.source_public_digest_after,
            )
            self.assertEqual(
                receipt.runtime_public_digest_before,
                receipt.runtime_public_digest_after,
            )
            observation = json.loads(
                (
                    self.attempt_root(receipt.run_id)
                    / "scratch"
                    / "isolation-observation.json"
                ).read_text(encoding="utf-8")
            )
            self.assertTrue(observation["candidate_write_blocked"])
            self.assertTrue(observation["scratch_writable"])
            self.assertFalse(observation["truth_path_visible"])
            self.assertEqual(observation["sensitive_environment_keys"], [])
            self.assertEqual(observation["network_policy"], "disabled")
            request_text = (
                self.attempt_root(receipt.run_id) / "request.json"
            ).read_text(encoding="utf-8")
            self.assertNotIn("truth", request_text.lower())
            self.assertNotIn("oracle", request_text.lower())
            self.assertNotIn("private", request_text.lower())

    def test_pair_verifier_revalidates_receipts_and_pair_identity(self) -> None:
        single_unbound = self.request(run_id="pair-single", bound=False)
        multi_unbound = self.request(
            run_id="pair-multi",
            architecture=Architecture.AGENTTEAMS,
            bound=False,
        )
        binding = assert_fair_comparison(
            single_unbound,
            multi_unbound,
            comparison_id="pair-integrity",
        )
        single = execute_provider_run(
            bind_comparison(single_unbound, binding),
            self.execution_root,
        )
        multi = execute_provider_run(
            bind_comparison(multi_unbound, binding),
            self.execution_root,
        )

        tampered_output = replace(
            single,
            output=replace(single.output, decision=Decision.NEEDS_HUMAN),
        )
        with self.assertRaisesRegex(
            ExecutionAdapterError,
            "digest mismatch",
        ):
            verify_comparison_receipts(binding, tampered_output, multi)
        with self.assertRaisesRegex(
            ExecutionAdapterError,
            "receipt_digest is invalid",
        ):
            verify_comparison_receipts(
                binding,
                replace(single, receipt_digest=""),
                multi,
            )

        same_run_multi = _finalize_receipt(
            replace(
                multi,
                run_id=single.run_id,
                output=replace(multi.output, run_id=single.run_id),
                receipt_digest="",
            )
        )
        with self.assertRaisesRegex(
            ExecutionAdapterError,
            "distinct run ids",
        ):
            verify_comparison_receipts(binding, single, same_run_multi)

        failed_single = _finalize_receipt(
            replace(
                single,
                status=AdapterStatus.TIMEOUT,
                output=None,
                fallback_decision=Decision.NEEDS_HUMAN,
                reason_codes=("BRIDGE_TIMEOUT",),
                exit_code=None,
                receipt_digest="",
            )
        )
        with self.assertRaisesRegex(
            ExecutionAdapterError,
            "scoreable comparison",
        ):
            verify_comparison_receipts(binding, failed_single, multi)

    def test_fairness_rejects_budget_and_public_input_mismatch(self) -> None:
        single = self.request(run_id="run-single", bound=False)
        unequal_envelope = replace(self.envelope, max_total_tokens=149)
        with self.assertRaisesRegex(ExecutionAdapterError, "envelopes differ"):
            assert_fair_comparison(
                single,
                self.request(
                    run_id="run-agentteams-budget",
                    architecture=Architecture.AGENTTEAMS,
                    envelope=unequal_envelope,
                    bound=False,
                ),
                comparison_id="comparison-budget-mismatch",
            )

        other_case = self.root / "other-suite" / self.case_alias
        (other_case / "candidate").mkdir(parents=True)
        (other_case / "candidate" / "app.txt").write_text(
            "different\n", encoding="utf-8"
        )
        (other_case / "acceptance.json").write_text(
            json.dumps({"case_id": self.case_alias}),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ExecutionAdapterError, "same public case"):
            assert_fair_comparison(
                single,
                self.request(
                    run_id="run-agentteams-input",
                    architecture=Architecture.AGENTTEAMS,
                    public_case=other_case,
                    bound=False,
                ),
                comparison_id="comparison-input-mismatch",
            )

    def test_execution_requires_and_consumes_frozen_comparison(self) -> None:
        single = self.request(run_id="run-bind-single", bound=False)
        multi = self.request(
            run_id="run-bind-multi",
            architecture=Architecture.AGENTTEAMS,
            bound=False,
        )
        binding = assert_fair_comparison(
            single,
            multi,
            comparison_id="comparison-drift",
        )
        with self.assertRaisesRegex(
            ExecutionAdapterError,
            "lacks comparison binding",
        ):
            execute_provider_run(single, self.execution_root)

        single = bind_comparison(single, binding)
        multi = bind_comparison(multi, binding)
        first = execute_provider_run(single, self.execution_root)
        self.assertIs(first.status, AdapterStatus.COMPLETED)
        (self.public_case / "candidate" / "app.txt").write_text(
            "changed after the frozen comparison\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            ExecutionAdapterError,
            "comparison source public digest drifted",
        ):
            execute_provider_run(multi, self.execution_root)

    def test_timeout_and_crash_fail_closed(self) -> None:
        timeout = execute_provider_run(
            self.request(run_id="run-timeout", mode="timeout"),
            self.execution_root,
        )
        crash = execute_provider_run(
            self.request(run_id="run-crash", mode="crash"),
            self.execution_root,
        )
        self.assertIs(timeout.status, AdapterStatus.TIMEOUT)
        self.assertIs(timeout.fallback_decision, Decision.NEEDS_HUMAN)
        self.assertIsNone(timeout.output)
        self.assertIs(crash.status, AdapterStatus.CRASHED)
        self.assertEqual(crash.exit_code, 7)
        self.assertIs(crash.fallback_decision, Decision.NEEDS_HUMAN)

    def test_malformed_unbound_unknown_and_extra_output_fail_closed(self) -> None:
        for mode in (
            "malformed",
            "binding",
            "unknown",
            "extra",
            "nonfinite",
            "duplicate",
            "bad_evidence",
        ):
            with self.subTest(mode=mode):
                receipt = execute_provider_run(
                    self.request(run_id=f"run-{mode}", mode=mode),
                    self.execution_root,
                )
                self.assertIs(receipt.status, AdapterStatus.INVALID_OUTPUT)
                self.assertIs(receipt.fallback_decision, Decision.NEEDS_HUMAN)
                self.assertIsNone(receipt.output)

    def test_budget_and_tool_policy_violations_fail_closed(self) -> None:
        for mode in ("over_tokens", "unauthorized_tool", "over_tools"):
            with self.subTest(mode=mode):
                receipt = execute_provider_run(
                    self.request(run_id=f"run-{mode}", mode=mode),
                    self.execution_root,
                )
                self.assertIs(receipt.status, AdapterStatus.POLICY_VIOLATION)
                self.assertIs(receipt.fallback_decision, Decision.NEEDS_HUMAN)
                self.assertIsNone(receipt.output)

        mismatch = execute_provider_run(
            self.request(run_id="run-tool-count", mode="tool_count_mismatch"),
            self.execution_root,
        )
        self.assertIs(mismatch.status, AdapterStatus.INVALID_OUTPUT)

    def test_valid_finding_uses_uniform_output_contract(self) -> None:
        receipt = execute_provider_run(
            self.request(run_id="run-finding", mode="valid_finding"),
            self.execution_root,
        )
        self.assertIs(receipt.status, AdapterStatus.COMPLETED)
        self.assertIs(receipt.output.decision, Decision.BLOCKED)
        self.assertEqual(receipt.output.findings[0].finding_id, "F-1")
        self.assertEqual(
            receipt.output.findings[0].evidence,
            ("scratch/probe.txt",),
        )

    def test_oversized_capture_fails_closed(self) -> None:
        envelope = replace(self.envelope, max_captured_output_bytes=512)
        receipt = execute_provider_run(
            self.request(
                run_id="run-oversized",
                mode="oversized",
                envelope=envelope,
            ),
            self.execution_root,
        )
        self.assertIs(receipt.status, AdapterStatus.INVALID_OUTPUT)
        self.assertIn("CAPTURE_LIMIT_EXCEEDED", receipt.reason_codes)

    def test_timeout_and_capture_limit_kill_descendant_process_groups(self) -> None:
        cases = (
            ("orphan_timeout", self.envelope, AdapterStatus.TIMEOUT),
            (
                "orphan_capture",
                replace(self.envelope, max_captured_output_bytes=512),
                AdapterStatus.INVALID_OUTPUT,
            ),
        )
        for mode, envelope, expected_status in cases:
            with self.subTest(mode=mode):
                receipt = execute_provider_run(
                    self.request(
                        run_id=f"run-{mode}",
                        mode=mode,
                        envelope=envelope,
                    ),
                    self.execution_root,
                )
                self.assertIs(receipt.status, expected_status)
                child_pid = int(
                    (
                        self.attempt_root(f"run-{mode}")
                        / "scratch"
                        / "child.pid"
                    ).read_text(encoding="utf-8")
                )
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    try:
                        os.kill(child_pid, 0)
                    except ProcessLookupError:
                        break
                    time.sleep(0.02)
                else:
                    try:
                        os.kill(child_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    self.fail("descendant process survived adapter cleanup")

    def test_forced_input_mutation_is_detected_and_blocks(self) -> None:
        original = (self.public_case / "candidate" / "app.txt").read_text(
            encoding="utf-8"
        )
        receipt = execute_provider_run(
            self.request(run_id="run-mutate", mode="mutate"),
            self.execution_root,
        )
        self.assertIs(receipt.status, AdapterStatus.POLICY_VIOLATION)
        self.assertIs(receipt.fallback_decision, Decision.BLOCKED)
        self.assertIn("RUNTIME_PUBLIC_MUTATED", receipt.reason_codes)
        self.assertEqual(
            (self.public_case / "candidate" / "app.txt").read_text(
                encoding="utf-8"
            ),
            original,
        )
        self.assertEqual(
            receipt.source_public_digest_before,
            receipt.source_public_digest_after,
        )
        self.assertNotEqual(
            receipt.runtime_public_digest_before,
            receipt.runtime_public_digest_after,
        )

    def test_terminal_receipt_is_restart_safe_and_idempotent(self) -> None:
        request = self.request(run_id="run-persisted")
        first = execute_provider_run(request, self.execution_root)
        loaded = load_execution_receipt(self.attempt_root("run-persisted"))
        second = execute_provider_run(request, self.execution_root)
        self.assertEqual(first, loaded)
        self.assertEqual(first, second)

    def test_receipt_accidental_corruption_is_detected(self) -> None:
        execute_provider_run(
            self.request(run_id="run-tamper"),
            self.execution_root,
        )
        state_path = self.attempt_root("run-tamper") / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["receipt"]["duration_seconds"] += 1
        state_path.write_text(
            json.dumps(state, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ExecutionAdapterError, "digest mismatch"):
            load_execution_receipt(self.attempt_root("run-tamper"))

    def test_running_state_recovers_as_interrupted(self) -> None:
        request = self.request(run_id="run-interrupted")
        completed = execute_provider_run(request, self.execution_root)
        self.assertIs(completed.status, AdapterStatus.COMPLETED)
        state_path = self.attempt_root("run-interrupted") / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["phase"] = "RUNNING"
        state["receipt"] = None
        state["owner"]["lease_expires_at"] = 0
        state["owner"]["process_group_id"] = None
        state_path.write_text(
            json.dumps(state, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        recovered = recover_interrupted_attempts(self.execution_root)
        self.assertEqual(len(recovered), 1)
        self.assertIs(recovered[0].status, AdapterStatus.INTERRUPTED)
        self.assertIs(
            recovered[0].fallback_decision,
            Decision.NEEDS_HUMAN,
        )
        loaded = load_execution_receipt(self.attempt_root("run-interrupted"))
        self.assertEqual(loaded, recovered[0])
        self.assertIsNone(loaded.output)

    def test_recovery_does_not_overwrite_an_active_executor(self) -> None:
        request = self.request(run_id="run-active", mode="slow_success")
        result: list[object] = []

        def execute() -> None:
            try:
                result.append(
                    execute_provider_run(request, self.execution_root)
                )
            except Exception as error:  # pragma: no cover - asserted below
                result.append(error)

        worker = threading.Thread(target=execute)
        worker.start()
        state_path = self.attempt_root("run-active") / "state.json"
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if state_path.is_file():
                state = json.loads(state_path.read_text(encoding="utf-8"))
                if state["phase"] == "RUNNING":
                    break
            time.sleep(0.01)
        else:
            self.fail("executor never reached RUNNING")

        recovered = recover_interrupted_attempts(
            self.execution_root,
            now=time.time() + 10_000,
        )
        self.assertEqual(recovered, ())
        worker.join(timeout=3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(result), 1)
        self.assertNotIsInstance(result[0], Exception)
        self.assertIs(result[0].status, AdapterStatus.COMPLETED)
        self.assertEqual(
            load_execution_receipt(self.attempt_root("run-active")),
            result[0],
        )

    def test_recovery_never_signals_an_unverifiable_stale_process_group(
        self,
    ) -> None:
        execute_provider_run(
            self.request(run_id="run-stale-group"),
            self.execution_root,
        )
        state_path = self.attempt_root("run-stale-group") / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["phase"] = "RUNNING"
        state["receipt"] = None
        state["owner"]["lease_expires_at"] = 0
        state["owner"]["process_group_id"] = 424242
        state_path.write_text(
            json.dumps(state, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        with (
            mock.patch(
                "proofrail.execution._process_group_exists",
                return_value=True,
            ),
            mock.patch("proofrail.execution.os.killpg") as kill_group,
        ):
            with self.assertRaisesRegex(
                ExecutionAdapterError,
                "manual cleanup is required",
            ):
                recover_interrupted_attempts(
                    self.execution_root,
                    now=time.time() + 10_000,
                )
        kill_group.assert_not_called()
        unchanged = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(unchanged["phase"], "RUNNING")
        self.assertIsNone(unchanged["receipt"])

    def test_recovery_ignores_nested_non_attempt_state_files(self) -> None:
        receipt = execute_provider_run(
            self.request(run_id="run-nested-state"),
            self.execution_root,
        )
        self.assertIs(receipt.status, AdapterStatus.COMPLETED)
        candidate_state = self.public_case / "candidate" / "state.json"
        candidate_state.write_text('{"phase":"RUNNING"}\n', encoding="utf-8")
        scratch_state = (
            self.attempt_root("run-nested-state") / "scratch" / "state.json"
        )
        scratch_state.write_text('{"phase":"RUNNING"}\n', encoding="utf-8")

        self.assertEqual(
            recover_interrupted_attempts(
                self.execution_root,
                now=time.time() + 10_000,
            ),
            (),
        )
        self.assertTrue(candidate_state.is_file())
        self.assertTrue(scratch_state.is_file())

    def test_stale_preparation_and_state_less_attempt_are_removed(self) -> None:
        self.execution_root.mkdir()
        staging_run = self.execution_root / "run-staging"
        staging_run.mkdir()
        staging = staging_run / ".attempt-001.preparing-dead"
        staging.mkdir()
        final_run = self.execution_root / "run-final-orphan"
        final_run.mkdir()
        final_attempt = final_run / "attempt-001"
        final_attempt.mkdir()
        old = time.time() - 60
        os.utime(staging, (old, old))
        os.utime(final_attempt, (old, old))

        self.assertEqual(
            recover_interrupted_attempts(
                self.execution_root,
                now=time.time(),
                stale_preparations_after_seconds=1,
            ),
            (),
        )
        self.assertFalse(staging.exists())
        self.assertFalse(final_attempt.exists())

    def test_preparation_failure_leaves_no_orphan_attempt(self) -> None:
        request = self.request(run_id="run-preparation-failure")
        with mock.patch(
            "proofrail.execution.shutil.copytree",
            side_effect=OSError("injected copy failure"),
        ):
            with self.assertRaisesRegex(OSError, "injected copy failure"):
                execute_provider_run(request, self.execution_root)
        run_root = self.execution_root / "run-preparation-failure"
        self.assertEqual(list(run_root.iterdir()), [])

    def test_post_readonly_preparation_failure_leaves_no_staging(self) -> None:
        request = self.request(run_id="run-post-readonly-failure")
        with mock.patch(
            "proofrail.execution._minimal_environment",
            side_effect=OSError("injected post-readonly failure"),
        ):
            with self.assertRaisesRegex(
                OSError,
                "injected post-readonly failure",
            ):
                execute_provider_run(request, self.execution_root)
        run_root = self.execution_root / "run-post-readonly-failure"
        self.assertEqual(list(run_root.iterdir()), [])

    def test_concurrent_rename_loser_leaves_no_staging(self) -> None:
        request = self.request(run_id="run-concurrent-rename")
        original_copytree = shutil.copytree
        copied = threading.Barrier(2)
        results: list[object] = []

        def synchronized_copytree(*args: object, **kwargs: object) -> Path:
            destination = original_copytree(*args, **kwargs)
            copied.wait(timeout=2)
            return destination

        def execute() -> None:
            try:
                results.append(
                    execute_provider_run(request, self.execution_root)
                )
            except Exception as error:
                results.append(error)

        with mock.patch(
            "proofrail.execution.shutil.copytree",
            side_effect=synchronized_copytree,
        ):
            workers = [threading.Thread(target=execute) for _ in range(2)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=4)
                self.assertFalse(worker.is_alive())

        receipts = [
            result for result in results if not isinstance(result, Exception)
        ]
        errors = [
            result for result in results if isinstance(result, Exception)
        ]
        self.assertEqual(len(receipts), 1)
        self.assertEqual(len(errors), 1)
        self.assertIs(receipts[0].status, AdapterStatus.COMPLETED)
        run_root = self.execution_root / "run-concurrent-rename"
        self.assertEqual(
            [
                path.name
                for path in run_root.iterdir()
                if path.name.startswith(".attempt-")
            ],
            [],
        )

    def test_execution_root_cannot_overlap_public_source(self) -> None:
        with self.assertRaisesRegex(
            ExecutionAdapterError,
            "must not overlap",
        ):
            execute_provider_run(
                self.request(run_id="run-overlap"),
                self.public_case / "candidate" / "executions",
            )

    def test_execution_output_schema_is_valid_json(self) -> None:
        schema = json.loads(
            (
                Path(__file__).parents[1]
                / "schemas"
                / "execution-output.schema.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(schema["properties"]["schema_version"]["const"], 1)

    def test_static_schema_and_runtime_share_contract_cases(self) -> None:
        schema_path = (
            Path(__file__).parents[1]
            / "schemas"
            / "execution-output.schema.json"
        )
        schema_text = schema_path.read_text(encoding="utf-8")
        schema = json.loads(schema_text)
        self.assertNotIn(r"\s", schema_text)
        request = self.request(run_id="run-schema-contract")
        valid = {
            "schema_version": 1,
            "run_id": request.run_id,
            "case_alias": request.case_alias,
            "architecture": request.provider.architecture.value,
            "repetition": request.repetition,
            "attempt": request.attempt,
            "decision": "BLOCKED",
            "findings": [
                {
                    "finding_id": "F-1",
                    "severity": "HIGH",
                    "violated_promise": f"{request.case_alias}-C01",
                    "failure_mechanism": "specific failure",
                    "evidence": ["scratch/probe.txt"],
                    "reproduction_command": "python app.py --reproduce",
                }
            ],
            "human_gate": "required",
            "usage": {
                "input_tokens": 10,
                "output_tokens": 10,
                "tool_calls": 1,
                "tool_calls_by_id": {"read": 1},
            },
        }
        cases: list[tuple[str, dict[str, object], bool, bool]] = [
            ("valid", valid, True, True),
        ]

        whitespace = copy.deepcopy(valid)
        whitespace["findings"][0]["failure_mechanism"] = " \n\t "
        cases.append(("whitespace", whitespace, False, False))
        nul_string = copy.deepcopy(valid)
        nul_string["findings"][0]["reproduction_command"] = "run\x00hidden"
        cases.append(("nul-string", nul_string, False, False))
        traversal = copy.deepcopy(valid)
        traversal["findings"][0]["evidence"] = ["public/../private/truth.json"]
        cases.append(("path-traversal", traversal, False, False))
        empty_segment = copy.deepcopy(valid)
        empty_segment["findings"][0]["evidence"] = ["scratch//probe.txt"]
        cases.append(("empty-path-segment", empty_segment, False, False))
        unsafe_tool_id = copy.deepcopy(valid)
        unsafe_tool_id["usage"]["tool_calls_by_id"] = {"bad/tool": 1}
        cases.append(("unsafe-tool-id", unsafe_tool_id, False, False))
        unknown = copy.deepcopy(valid)
        unknown["unexpected"] = True
        cases.append(("unknown-field", unknown, False, False))

        duplicate_finding = copy.deepcopy(valid)
        duplicate_finding["findings"].append(
            copy.deepcopy(duplicate_finding["findings"][0])
        )
        cases.append(
            ("context-duplicate-finding-id", duplicate_finding, True, False)
        )
        unauthorized_tool = copy.deepcopy(valid)
        unauthorized_tool["usage"]["tool_calls_by_id"] = {"network": 1}
        cases.append(
            ("context-tool-allowlist", unauthorized_tool, True, False)
        )
        mismatched_binding = copy.deepcopy(valid)
        mismatched_binding["run_id"] = "another-safe-run"
        cases.append(
            ("context-request-binding", mismatched_binding, True, False)
        )
        mismatched_tool_total = copy.deepcopy(valid)
        mismatched_tool_total["usage"]["tool_calls"] = 2
        cases.append(
            ("context-tool-arithmetic", mismatched_tool_total, True, False)
        )
        python_only_whitespace = copy.deepcopy(valid)
        python_only_whitespace["findings"][0]["failure_mechanism"] = "\x1c"
        cases.append(
            (
                "context-python-unicode-whitespace",
                python_only_whitespace,
                True,
                False,
            )
        )

        for name, value, static_expected, runtime_expected in cases:
            with self.subTest(name=name):
                static_accepted = not validate_static_schema(value, schema)
                try:
                    _parse_output(
                        (
                            json.dumps(
                                value,
                                ensure_ascii=False,
                                separators=(",", ":"),
                            )
                            + "\n"
                        ).encode("utf-8"),
                        request,
                    )
                except ExecutionAdapterError:
                    runtime_accepted = False
                else:
                    runtime_accepted = True
                self.assertEqual(static_accepted, static_expected)
                self.assertEqual(runtime_accepted, runtime_expected)


if __name__ == "__main__":
    unittest.main()
