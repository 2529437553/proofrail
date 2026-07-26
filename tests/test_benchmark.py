from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from proofrail.benchmark import BenchmarkError, discover_cases, run_case, run_suite
from proofrail.models import Decision


class BenchmarkRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "cases"
        self.case = self.root / "fx-01"
        public = self.case / "public"
        private = self.case / "private"
        candidate = public / "candidate"
        candidate.mkdir(parents=True)
        private.mkdir(parents=True)
        (candidate / "payload.txt").write_text("stable\n", encoding="utf-8")
        (public / "acceptance.json").write_text(
            json.dumps({"case_id": "FX-01", "promise": "clean"}),
            encoding="utf-8",
        )
        (private / "truth.json").write_text(
            json.dumps(
                {
                    "case_id": "FX-01",
                    "expected_decision": Decision.READY_FOR_HUMAN_APPROVAL.value,
                    "findings": [],
                }
            ),
            encoding="utf-8",
        )
        self.oracle = private / "oracle.py"
        self._write_oracle(
            "import json\n"
            "print(json.dumps({'case_id':'FX-01','passed':True,"
            "'observations':{},'artifacts':[]}))\n"
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _write_oracle(self, body: str) -> None:
        self.oracle.write_text(body, encoding="utf-8")

    def test_discovers_and_repeats_stable_case(self) -> None:
        cases = discover_cases(self.root)
        results = run_suite(cases, repetitions=2)
        self.assertEqual(len(results), 2)
        self.assertTrue(all(item.passed for item in results))
        self.assertTrue(
            all(
                item.expected_decision is Decision.READY_FOR_HUMAN_APPROVAL
                for item in results
            )
        )

    def test_truth_disagreement_fails_closed(self) -> None:
        truth = self.case / "private" / "truth.json"
        truth.write_text(
            json.dumps(
                {
                    "case_id": "FX-01",
                    "expected_decision": Decision.BLOCKED.value,
                    "findings": [],
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BenchmarkError, "truth is unstable"):
            run_case(self.case)

    def test_oracle_extra_output_is_rejected(self) -> None:
        self._write_oracle(
            "import json\n"
            "print('debug')\n"
            "print(json.dumps({'case_id':'FX-01','passed':True,"
            "'observations':{},'artifacts':[]}))\n"
        )
        with self.assertRaisesRegex(BenchmarkError, "exactly one"):
            run_case(self.case)


if __name__ == "__main__":
    unittest.main()
