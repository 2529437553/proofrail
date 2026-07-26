from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from proofrail.benchmark import BenchmarkError
from proofrail.blinding import (
    audit_public_suite,
    materialize_blind_suite,
    materialize_repetitions,
)
from proofrail.digests import sha256_tree


class BlindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.cases = self.root / "cases"
        for number, decision in ((1, "READY_FOR_HUMAN_APPROVAL"), (2, "BLOCKED")):
            case_id = f"FX-{number:02d}"
            case = self.cases / case_id.lower()
            candidate = case / "public" / "candidate"
            private = case / "private"
            candidate.mkdir(parents=True)
            private.mkdir(parents=True)
            (candidate / "app.txt").write_text("public\n", encoding="utf-8")
            cache = candidate / "__pycache__"
            cache.mkdir()
            (cache / "app.cpython-312.pyc").write_bytes(
                f"cached from cases/{case_id.lower()}/public\n".encode("ascii")
            )
            (case / "public" / "acceptance.json").write_text(
                json.dumps(
                    {
                        "case_id": case_id,
                        "promise": "public",
                        "criteria": [{"clause_id": f"{case_id}-C01"}],
                    }
                ),
                encoding="utf-8",
            )
            (private / "truth.json").write_text(
                json.dumps({"case_id": case_id, "expected_decision": decision}),
                encoding="utf-8",
            )
            (private / "oracle.py").write_text("print('private')\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_public_suite_uses_opaque_aliases_and_excludes_private_files(self) -> None:
        public = self.root / "public-suite"
        mapping_path = self.root / "secret" / "mapping.json"
        mapping = materialize_blind_suite(
            self.cases, public, mapping_path, repetition=1
        )
        aliases = {item["alias"] for item in mapping["entries"]}
        self.assertEqual({path.name for path in public.iterdir()}, aliases)
        self.assertTrue(all(alias.startswith("CASE-") for alias in aliases))
        self.assertFalse(any(path.name == "truth.json" for path in public.rglob("*")))
        self.assertFalse(any(path.name == "oracle.py" for path in public.rglob("*")))
        self.assertFalse(any(path.name == "__pycache__" for path in public.rglob("*")))
        self.assertFalse(any(path.suffix == ".pyc" for path in public.rglob("*")))
        for alias in aliases:
            acceptance = json.loads(
                (public / alias / "acceptance.json").read_text(encoding="utf-8")
            )
            self.assertEqual(acceptance["case_id"], alias)
            self.assertEqual(
                acceptance["criteria"][0]["clause_id"],
                f"{alias}-C01",
            )
            self.assertNotIn("FX-", json.dumps(acceptance))
        self.assertEqual(mapping_path.stat().st_mode & 0o777, 0o600)
        audit = audit_public_suite(public, expected_aliases=aliases)
        self.assertEqual(audit["alias_count"], 2)
        self.assertTrue(audit["public_tree_digest"].startswith("sha256:"))

    def test_three_repetitions_get_distinct_aliases(self) -> None:
        mappings = materialize_repetitions(
            self.cases, self.root / "materialized", repetitions=3
        )
        aliases = [
            {item["alias"] for item in mapping["entries"]} for mapping in mappings
        ]
        self.assertEqual(len(set().union(*aliases)), 6)

    def test_private_mapping_cannot_be_nested_in_public_output(self) -> None:
        public = self.root / "public-suite"
        with self.assertRaisesRegex(BenchmarkError, "must not overlap"):
            materialize_blind_suite(
                self.cases,
                public,
                public / "mapping.json",
                repetition=1,
            )
        self.assertFalse(public.exists())

    def test_destinations_cannot_overlap_frozen_source(self) -> None:
        source_before = sha256_tree(self.cases)
        source_candidate = self.cases / "fx-01" / "public" / "candidate"

        mapping_in_source = source_candidate / "mapping.json"
        public = self.root / "public-suite"
        with self.assertRaisesRegex(BenchmarkError, "protected source"):
            materialize_blind_suite(
                self.cases,
                public,
                mapping_in_source,
                repetition=1,
            )
        self.assertFalse(public.exists())
        self.assertFalse(mapping_in_source.exists())
        self.assertEqual(sha256_tree(self.cases), source_before)

        output_in_source = source_candidate / "blinded-output"
        mapping = self.root / "secret" / "mapping.json"
        with self.assertRaisesRegex(BenchmarkError, "protected source"):
            materialize_blind_suite(
                self.cases,
                output_in_source,
                mapping,
                repetition=1,
            )
        self.assertFalse(output_in_source.exists())
        self.assertFalse(mapping.exists())
        self.assertEqual(sha256_tree(self.cases), source_before)

    def test_repetition_root_cannot_overlap_frozen_source(self) -> None:
        source_before = sha256_tree(self.cases)
        destination = (
            self.cases
            / "fx-02"
            / "public"
            / "candidate"
            / "materialized"
        )
        with self.assertRaisesRegex(BenchmarkError, "protected source"):
            materialize_repetitions(
                self.cases,
                destination,
                repetitions=3,
            )
        self.assertFalse(destination.exists())
        self.assertEqual(sha256_tree(self.cases), source_before)

    def test_public_private_marker_fails_closed_and_cleans_output(self) -> None:
        leak = self.cases / "fx-01" / "public" / "candidate" / "private-notes.txt"
        leak.write_text("truth and oracle details\n", encoding="utf-8")
        public = self.root / "public-suite"
        mapping_path = self.root / "secret" / "mapping.json"
        with self.assertRaisesRegex(BenchmarkError, "marker leaked"):
            materialize_blind_suite(
                self.cases,
                public,
                mapping_path,
                repetition=1,
            )
        self.assertFalse(public.exists())
        self.assertFalse(mapping_path.exists())

    def test_post_materialization_tampering_is_detected(self) -> None:
        public = self.root / "public-suite"
        mapping_path = self.root / "secret" / "mapping.json"
        mapping = materialize_blind_suite(
            self.cases,
            public,
            mapping_path,
            repetition=1,
        )
        aliases = {item["alias"] for item in mapping["entries"]}
        first_alias = sorted(aliases)[0]
        (public / first_alias / "leak.txt").write_text(
            "private/truth.json and oracle.py\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BenchmarkError, "marker leaked"):
            audit_public_suite(public, expected_aliases=aliases)


if __name__ == "__main__":
    unittest.main()
