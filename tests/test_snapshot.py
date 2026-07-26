from __future__ import annotations

import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import proofrail.snapshot as snapshot_module
from proofrail.snapshot import (
    SnapshotError,
    create_sealed_snapshot,
    verify_sealed_snapshot,
)


def _unlock_and_remove(path: Path) -> None:
    if not os.path.lexists(path):
        return
    if path.is_symlink() or path.is_file():
        path.unlink()
        return
    path.chmod(stat.S_IMODE(path.lstat().st_mode) | stat.S_IRWXU)
    for directory, directory_names, file_names in os.walk(path, topdown=True):
        directory_path = Path(directory)
        directory_path.chmod(
            stat.S_IMODE(directory_path.lstat().st_mode) | stat.S_IRWXU
        )
        for name in directory_names:
            child = directory_path / name
            if not child.is_symlink():
                child.chmod(stat.S_IMODE(child.lstat().st_mode) | stat.S_IRWXU)
        for name in file_names:
            child = directory_path / name
            if not child.is_symlink():
                child.chmod(stat.S_IMODE(child.lstat().st_mode) | stat.S_IWUSR)
    shutil.rmtree(path)


class SnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = Path(tempfile.mkdtemp())
        self.source = self.workspace / "source"
        self.store = self.workspace / "store"
        self.source.mkdir()
        self.store.mkdir()

    def tearDown(self) -> None:
        _unlock_and_remove(self.workspace)

    def _populate_source(self) -> None:
        (self.source / "nested").mkdir()
        (self.source / "nested" / "empty").mkdir()
        candidate = self.source / "nested" / "candidate.txt"
        candidate.write_text("candidate-v1\n", encoding="utf-8")
        candidate.chmod(0o640)
        script = self.source / "run.sh"
        script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        script.chmod(0o755)

    def test_create_seals_at_digest_path_and_verifies(self) -> None:
        self._populate_source()

        result = create_sealed_snapshot(self.source, self.store)

        self.assertFalse(result.reused)
        self.assertEqual(result.path, self.store.resolve() / result.digest)
        self.assertEqual(result.path.name, result.digest)
        self.assertEqual(
            (result.path / "nested" / "candidate.txt").read_text(encoding="utf-8"),
            "candidate-v1\n",
        )
        verify_sealed_snapshot(result.path, self.store, result.digest)
        for directory, _, file_names in os.walk(result.path):
            directory_path = Path(directory)
            self.assertEqual(directory_path.lstat().st_mode & 0o222, 0)
            for name in file_names:
                self.assertEqual((directory_path / name).lstat().st_mode & 0o222, 0)
        self.assertEqual((self.source / "run.sh").lstat().st_mode & 0o200, 0o200)
        self.assertFalse(
            any(path.name.startswith(".proofrail-snapshot-") for path in self.store.iterdir())
        )

    def test_existing_valid_digest_is_verified_and_reused(self) -> None:
        self._populate_source()
        first = create_sealed_snapshot(self.source, self.store)
        inode = first.path.stat().st_ino

        second = create_sealed_snapshot(self.source, self.store)

        self.assertTrue(second.reused)
        self.assertEqual(second.digest, first.digest)
        self.assertEqual(second.path.stat().st_ino, inode)
        self.assertEqual(
            [path.resolve() for path in self.store.iterdir()],
            [first.path.resolve()],
        )

    def test_symlink_and_special_file_are_rejected(self) -> None:
        target = self.source / "target.txt"
        target.write_text("target", encoding="utf-8")
        (self.source / "link.txt").symlink_to(target)
        with self.assertRaisesRegex(SnapshotError, "symlink"):
            create_sealed_snapshot(self.source, self.store)
        (self.source / "link.txt").unlink()

        fifo = self.source / "pipe"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(SnapshotError, "special"):
            create_sealed_snapshot(self.source, self.store)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_source_change_during_copy_is_rejected_and_temp_is_removed(self) -> None:
        candidate = self.source / "candidate.txt"
        candidate.write_text("before", encoding="utf-8")
        original_copy = snapshot_module._copy_tree_preserving_modes

        def copy_then_mutate(source: Path, destination: Path) -> None:
            original_copy(source, destination)
            (source / "candidate.txt").write_text("after", encoding="utf-8")

        with patch.object(
            snapshot_module,
            "_copy_tree_preserving_modes",
            side_effect=copy_then_mutate,
        ):
            with self.assertRaisesRegex(SnapshotError, "source changed"):
                create_sealed_snapshot(self.source, self.store)

        self.assertEqual(list(self.store.iterdir()), [])

    def test_divergent_copy_is_rejected_and_temp_is_removed(self) -> None:
        (self.source / "candidate.txt").write_text("source", encoding="utf-8")
        original_copy = snapshot_module._copy_tree_preserving_modes

        def copy_then_corrupt(source: Path, destination: Path) -> None:
            original_copy(source, destination)
            (destination / "candidate.txt").write_text("copy", encoding="utf-8")

        with patch.object(
            snapshot_module,
            "_copy_tree_preserving_modes",
            side_effect=copy_then_corrupt,
        ):
            with self.assertRaisesRegex(SnapshotError, "does not match"):
                create_sealed_snapshot(self.source, self.store)

        self.assertEqual(list(self.store.iterdir()), [])

    def test_verifier_rejects_wrong_location_writable_node_and_tamper(self) -> None:
        self._populate_source()
        result = create_sealed_snapshot(self.source, self.store)
        other_store = self.workspace / "other-store"
        other_store.mkdir()

        with self.assertRaisesRegex(SnapshotError, "content-addressed location"):
            verify_sealed_snapshot(result.path, other_store, result.digest)

        candidate = result.path / "nested" / "candidate.txt"
        candidate.chmod(candidate.lstat().st_mode | stat.S_IWUSR)
        with self.assertRaisesRegex(SnapshotError, "writable"):
            verify_sealed_snapshot(result.path, self.store, result.digest)

        candidate.write_text("tampered", encoding="utf-8")
        candidate.chmod(candidate.lstat().st_mode & ~0o222)
        with self.assertRaisesRegex(SnapshotError, "digest mismatch"):
            verify_sealed_snapshot(result.path, self.store, result.digest)

    def test_invalid_existing_digest_directory_is_not_overwritten(self) -> None:
        self._populate_source()
        first = create_sealed_snapshot(self.source, self.store)
        original_inode = first.path.stat().st_ino
        first.path.chmod(first.path.lstat().st_mode | stat.S_IWUSR)

        with self.assertRaisesRegex(SnapshotError, "writable"):
            create_sealed_snapshot(self.source, self.store)

        self.assertEqual(first.path.stat().st_ino, original_inode)

    def test_rejects_noncanonical_digest_and_overlapping_store(self) -> None:
        with self.assertRaisesRegex(SnapshotError, "canonical"):
            verify_sealed_snapshot(self.store, self.store, "../escape")

        nested_store = self.source / "snapshot-store"
        with self.assertRaisesRegex(SnapshotError, "must not overlap"):
            create_sealed_snapshot(self.source, nested_store)
        self.assertFalse(nested_store.exists())


if __name__ == "__main__":
    unittest.main()
