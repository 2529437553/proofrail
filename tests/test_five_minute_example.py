from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest


class FiveMinuteExampleTests(unittest.TestCase):
    def test_ready_blocked_corrected_journey(self) -> None:
        root = Path(__file__).resolve().parents[1]
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
        }
        completed = subprocess.run(
            [
                sys.executable,
                str(root / "examples" / "five_minute_gate.py"),
                "--json",
            ],
            cwd=root,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertTrue(payload["all_results_verified"])
        self.assertTrue(payload["human_approval_still_required"])
        self.assertEqual(
            [item["outcome"] for item in payload["results"]],
            [
                "READY_FOR_HUMAN_APPROVAL",
                "BLOCKED",
                "READY_FOR_HUMAN_APPROVAL",
            ],
        )
        self.assertIn(
            "MANDATORY_PROBE_FAILED",
            payload["results"][1]["reason_codes"],
        )


if __name__ == "__main__":
    unittest.main()
