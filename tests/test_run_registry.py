from __future__ import annotations

import base64
import json
import tempfile
import threading
import unittest
from pathlib import Path

from proofrail.run_registry import RunNonceRegistry


def _bindings(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "run_id": "run-001",
        "contract_digest": "sha256:" + "1" * 64,
        "candidate_digest": "sha256:" + "2" * 64,
        "team_manifest_digest": "sha256:" + "3" * 64,
        "environment_digest": "sha256:" + "4" * 64,
        "branch_attempt": 1,
    }
    values.update(overrides)
    return values


class RunNonceRegistryTests(unittest.TestCase):
    def test_issue_is_high_entropy_and_persists_only_nonce_digest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "run-nonces.json"
            nonce = RunNonceRegistry(state_path).issue(**_bindings())
            decoded = base64.urlsafe_b64decode(nonce + "=" * (-len(nonce) % 4))
            self.assertEqual(len(decoded), 32)

            state_text = state_path.read_text(encoding="utf-8")
            state = json.loads(state_text)
            self.assertNotIn(nonce, state_text)
            self.assertEqual(state["version"], 1)
            self.assertEqual(len(state["records"]), 1)
            record = next(iter(state["records"].values()))
            self.assertEqual(
                {name: record[name] for name in _bindings()},
                _bindings(),
            )
            self.assertFalse(record["consumed"])

    def test_exact_binding_consumes_once_across_registry_instances(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "run-nonces.json"
            nonce = RunNonceRegistry(state_path).issue(**_bindings())
            self.assertTrue(RunNonceRegistry(state_path).consume(nonce, **_bindings()))
            self.assertFalse(RunNonceRegistry(state_path).consume(nonce, **_bindings()))

    def test_unknown_or_wrong_binding_fails_without_burning_nonce(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            registry = RunNonceRegistry(Path(directory) / "run-nonces.json")
            nonce = registry.issue(**_bindings())
            self.assertFalse(registry.consume("unknown-valid-token", **_bindings()))
            mismatches = {
                "run_id": "run-002",
                "contract_digest": "sha256:" + "5" * 64,
                "candidate_digest": "sha256:" + "6" * 64,
                "team_manifest_digest": "sha256:" + "7" * 64,
                "environment_digest": "sha256:" + "8" * 64,
                "branch_attempt": 2,
            }
            for name, value in mismatches.items():
                with self.subTest(binding=name):
                    self.assertFalse(
                        registry.consume(nonce, **_bindings(**{name: value}))
                    )
            self.assertTrue(registry.consume(nonce, **_bindings()))

    def test_concurrent_consumers_have_exactly_one_success(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "run-nonces.json"
            nonce = RunNonceRegistry(state_path).issue(**_bindings())
            barrier = threading.Barrier(16)
            results: list[bool] = []
            results_lock = threading.Lock()

            def consume() -> None:
                barrier.wait()
                result = RunNonceRegistry(state_path).consume(nonce, **_bindings())
                with results_lock:
                    results.append(result)

            threads = [threading.Thread(target=consume) for _ in range(16)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=5)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual(results.count(True), 1)
            self.assertEqual(results.count(False), 15)

    def test_rejects_loose_types_empty_fields_and_invalid_digests(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            registry = RunNonceRegistry(Path(directory) / "run-nonces.json")
            with self.assertRaises(TypeError):
                registry.issue(**_bindings(run_id=7))
            with self.assertRaises(ValueError):
                registry.issue(**_bindings(run_id=" "))
            with self.assertRaises(ValueError):
                registry.issue(**_bindings(contract_digest="not-a-digest"))
            with self.assertRaises(TypeError):
                registry.issue(**_bindings(branch_attempt=True))
            with self.assertRaises(ValueError):
                registry.issue(**_bindings(branch_attempt=0))

            nonce = registry.issue(**_bindings())
            with self.assertRaises(ValueError):
                registry.consume("", **_bindings())
            with self.assertRaises(TypeError):
                registry.consume(nonce, **_bindings(environment_digest=None))

    def test_corrupt_state_fails_closed_and_is_not_replaced(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "run-nonces.json"
            state_path.write_text('{"version":1,"records":[]}', encoding="utf-8")
            original = state_path.read_bytes()
            registry = RunNonceRegistry(state_path)
            with self.assertRaises(ValueError):
                registry.issue(**_bindings())
            self.assertEqual(state_path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
