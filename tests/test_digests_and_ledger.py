from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from proofrail.digests import resolve_evidence_locator, sha256_tree
from proofrail.ledger import EventLedger, verify_event_actor, verify_event_chain


class DigestAndLedgerTests(unittest.TestCase):
    def test_tree_digest_changes_with_content_or_mode_not_mtime(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "candidate.txt"
            path.write_text("one", encoding="utf-8")
            first = sha256_tree(root)
            path.touch()
            self.assertEqual(first, sha256_tree(root))
            path.write_text("two", encoding="utf-8")
            self.assertNotEqual(first, sha256_tree(root))
            second = sha256_tree(root)
            path.chmod(0o755)
            self.assertNotEqual(second, sha256_tree(root))

    def test_tree_digest_has_file_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as first_dir, tempfile.TemporaryDirectory() as second_dir:
            first = Path(first_dir)
            second = Path(second_dir)
            (first / "a").write_bytes(b"left")
            (first / "b").write_bytes(b"right")
            (second / "a").write_bytes(b"leftright")
            self.assertNotEqual(sha256_tree(first), sha256_tree(second))

    def test_tree_digest_includes_empty_directory_structure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = sha256_tree(root)
            (root / "required-output").mkdir()
            self.assertNotEqual(before, sha256_tree(root))

    def test_tree_rejects_symlink_file_and_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.mkdir()
            (target / "file.txt").write_text("content", encoding="utf-8")
            (root / "link-dir").symlink_to(target, target_is_directory=True)
            with self.assertRaises(ValueError):
                sha256_tree(root)

    def test_locator_rejects_escape_and_leaf_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real.txt"
            real.write_text("inside", encoding="utf-8")
            link = root / "link.txt"
            link.symlink_to(real)
            with self.assertRaises(ValueError):
                resolve_evidence_locator(root, "../outside.txt")
            with self.assertRaises(ValueError):
                resolve_evidence_locator(root, "link.txt")

    def test_event_chain_and_actor_attestation_detect_edits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            key = b"actor-key"
            ledger = EventLedger(Path(directory) / "events.jsonl")
            ledger.append(
                {"event_id": "1", "actor_id": "a", "action": "start"},
                signing_key=key,
            )
            ledger.append(
                {"event_id": "2", "actor_id": "a", "action": "finish"},
                signing_key=key,
            )
            records = list(ledger.read())
            self.assertEqual(verify_event_chain(records), (True, None))
            self.assertTrue(all(verify_event_actor(item, key) for item in records))
            records[0] = {**records[0], "action": "edited"}
            self.assertFalse(verify_event_chain(records)[0])
            self.assertFalse(verify_event_actor(records[0], key))


if __name__ == "__main__":
    unittest.main()
