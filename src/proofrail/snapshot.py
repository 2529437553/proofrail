"""Content-addressed, read-only snapshots for candidate delivery trees.

The snapshot store is intentionally simple: a candidate tree is copied into a
private temporary directory inside the store, checked against the source, made
read-only, and atomically renamed to its final ``sha256_tree`` digest.  Unix
mode bits provide accidental-mutation protection; callers that need protection
from a privileged local adversary must put the store on stronger immutable
storage.
"""

from __future__ import annotations

import errno
import os
import re
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .digests import sha256_tree


_DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}\Z")
_WRITE_BITS = stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH


class SnapshotError(ValueError):
    """Raised when a snapshot cannot be created or verified safely."""


@dataclass(frozen=True, slots=True)
class SealedSnapshot:
    """The durable identity and location of a sealed candidate tree."""

    digest: str
    path: Path
    reused: bool


def _lexists(path: Path) -> bool:
    return os.path.lexists(os.fspath(path))


def _require_directory(path: Path, *, label: str) -> Path:
    try:
        metadata = path.lstat()
    except FileNotFoundError as exc:
        raise SnapshotError(f"{label} does not exist: {path}") from exc
    if stat.S_ISLNK(metadata.st_mode):
        raise SnapshotError(f"{label} cannot be a symlink: {path}")
    if not stat.S_ISDIR(metadata.st_mode):
        raise SnapshotError(f"{label} is not a directory: {path}")
    return path.resolve(strict=True)


def _tree_digest(path: Path, *, label: str) -> str:
    try:
        return sha256_tree(path)
    except (OSError, ValueError) as exc:
        raise SnapshotError(f"invalid {label}: {exc}") from exc


def _copy_regular_file(source: Path, destination: Path) -> None:
    """Copy one file without following a leaf symlink and detect source races."""

    before = source.lstat()
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise SnapshotError(f"source contains a non-regular file: {source}")

    source_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    source_fd = os.open(source, source_flags)
    destination_fd: int | None = None
    try:
        opened = os.fstat(source_fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_dev != before.st_dev
            or opened.st_ino != before.st_ino
        ):
            raise SnapshotError(f"source file changed while opening: {source}")

        destination_fd = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        total = 0
        while True:
            chunk = os.read(source_fd, 1024 * 1024)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                written = os.write(destination_fd, view)
                if written <= 0:
                    raise SnapshotError(f"short write while copying: {source}")
                total += written
                view = view[written:]

        after = os.fstat(source_fd)
        if (
            total != before.st_size
            or after.st_size != before.st_size
            or after.st_mtime_ns != before.st_mtime_ns
            or stat.S_IMODE(after.st_mode) != stat.S_IMODE(before.st_mode)
        ):
            raise SnapshotError(f"source file changed while copying: {source}")
        os.fchmod(destination_fd, stat.S_IMODE(before.st_mode))
    finally:
        if destination_fd is not None:
            os.close(destination_fd)
        os.close(source_fd)


def _copy_tree_preserving_modes(source: Path, destination: Path) -> None:
    """Copy a validated directory tree without following links."""

    metadata = source.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise SnapshotError(f"source contains a non-directory node: {source}")

    with os.scandir(source) as iterator:
        entries = sorted(iterator, key=lambda item: item.name)
    for entry in entries:
        entry_metadata = entry.stat(follow_symlinks=False)
        source_path = Path(entry.path)
        destination_path = destination / entry.name
        if stat.S_ISLNK(entry_metadata.st_mode):
            raise SnapshotError(f"source contains a symlink: {source_path}")
        if stat.S_ISDIR(entry_metadata.st_mode):
            destination_path.mkdir(mode=0o700)
            _copy_tree_preserving_modes(source_path, destination_path)
            destination_path.chmod(stat.S_IMODE(entry_metadata.st_mode))
        elif stat.S_ISREG(entry_metadata.st_mode):
            _copy_regular_file(source_path, destination_path)
        else:
            raise SnapshotError(f"source contains a special file: {source_path}")


def _collect_tree_entries(root: Path) -> list[tuple[Path, bool]]:
    entries_found: list[tuple[Path, bool]] = []

    def visit(directory: Path) -> None:
        with os.scandir(directory) as iterator:
            entries = sorted(iterator, key=lambda item: item.name)
        for entry in entries:
            metadata = entry.stat(follow_symlinks=False)
            path = Path(entry.path)
            if stat.S_ISLNK(metadata.st_mode):
                raise SnapshotError(f"snapshot contains a symlink: {path}")
            if stat.S_ISDIR(metadata.st_mode):
                entries_found.append((path, True))
                visit(path)
            elif stat.S_ISREG(metadata.st_mode):
                entries_found.append((path, False))
            else:
                raise SnapshotError(f"snapshot contains a special file: {path}")

    visit(root)
    return entries_found


def _remove_write_permissions(root: Path) -> None:
    entries = _collect_tree_entries(root)
    for path, is_directory in reversed(entries):
        if not is_directory:
            mode = stat.S_IMODE(path.lstat().st_mode)
            path.chmod(mode & ~_WRITE_BITS)
    for path, is_directory in reversed(entries):
        if is_directory:
            mode = stat.S_IMODE(path.lstat().st_mode)
            path.chmod(mode & ~_WRITE_BITS)
    root_mode = stat.S_IMODE(root.lstat().st_mode)
    root.chmod(root_mode & ~_WRITE_BITS)


def _make_removable(root: Path) -> None:
    """Restore owner permissions only for cleanup of our private temp tree."""

    if not _lexists(root) or root.is_symlink():
        return
    try:
        root.chmod(stat.S_IMODE(root.lstat().st_mode) | stat.S_IRWXU)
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
    except OSError:
        # shutil.rmtree will report the original cleanup failure if this was not
        # sufficient; cleanup must never hide the snapshot creation exception.
        pass


def _cleanup_private_tree(root: Path) -> None:
    if _lexists(root):
        _make_removable(root)
        shutil.rmtree(root)


def _validate_digest(expected_digest: str) -> None:
    if not _DIGEST_PATTERN.fullmatch(expected_digest):
        raise SnapshotError("expected_digest must be canonical sha256:<64 lowercase hex>")


def verify_sealed_snapshot(
    root: Path | str,
    store: Path | str,
    expected_digest: str,
) -> None:
    """Verify location, node types, POSIX read-only bits, and tree digest.

    Success returns ``None``.  Every verification failure raises
    :class:`SnapshotError`.
    """

    _validate_digest(expected_digest)
    store_path = _require_directory(Path(store), label="snapshot store")
    root_input = Path(root)
    root_path = _require_directory(root_input, label="snapshot root")
    expected_path = store_path / expected_digest
    if root_path != expected_path or root_input.name != expected_digest:
        raise SnapshotError(
            f"snapshot root is not at its content-addressed location: {expected_path}"
        )

    nodes = [(root_path, True), *_collect_tree_entries(root_path)]
    for path, _ in nodes:
        if stat.S_IMODE(path.lstat().st_mode) & _WRITE_BITS:
            raise SnapshotError(f"snapshot node is writable: {path}")

    actual_digest = _tree_digest(root_path, label="sealed snapshot")
    if actual_digest != expected_digest:
        raise SnapshotError(
            f"sealed snapshot digest mismatch: expected {expected_digest}, "
            f"got {actual_digest}"
        )


def create_sealed_snapshot(
    source: Path | str,
    store: Path | str,
) -> SealedSnapshot:
    """Create or reuse a content-addressed read-only snapshot of ``source``."""

    source_input = Path(source)
    source_path = _require_directory(source_input, label="snapshot source")
    store_input = Path(store)
    # Check the prospective resolved location before mkdir so a rejected store
    # nested under the candidate cannot mutate the candidate merely by being
    # validated.  Recheck after creation below to cover concurrent path changes.
    prospective_store = store_input.resolve(strict=False)
    if (
        source_path == prospective_store
        or source_path in prospective_store.parents
        or prospective_store in source_path.parents
    ):
        raise SnapshotError("snapshot source and store must not overlap")
    try:
        store_input.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SnapshotError(f"cannot create snapshot store: {store_input}") from exc
    store_path = _require_directory(store_input, label="snapshot store")

    if (
        source_path == store_path
        or source_path in store_path.parents
        or store_path in source_path.parents
    ):
        raise SnapshotError("snapshot source and store must not overlap")

    source_before = _tree_digest(source_path, label="snapshot source")
    temporary = Path(
        tempfile.mkdtemp(prefix=".proofrail-snapshot-", dir=os.fspath(store_path))
    )
    published = False
    try:
        _copy_tree_preserving_modes(source_path, temporary)
        source_after = _tree_digest(source_path, label="snapshot source after copy")
        copied_digest = _tree_digest(temporary, label="snapshot copy")
        if source_after != source_before:
            raise SnapshotError("snapshot source changed while it was being copied")
        if copied_digest != source_after:
            raise SnapshotError("snapshot copy does not match its source")

        _remove_write_permissions(temporary)
        final_digest = _tree_digest(temporary, label="sealed snapshot copy")
        final_path = store_path / final_digest

        if _lexists(final_path):
            verify_sealed_snapshot(final_path, store_path, final_digest)
            return SealedSnapshot(final_digest, final_path, reused=True)

        try:
            os.rename(temporary, final_path)
            published = True
        except OSError as exc:
            # Another conforming writer may have won the race.  Reuse only if
            # the destination is a fully valid snapshot; never overwrite it.
            if exc.errno not in {errno.EEXIST, errno.ENOTEMPTY} and not _lexists(
                final_path
            ):
                raise
            verify_sealed_snapshot(final_path, store_path, final_digest)
            return SealedSnapshot(final_digest, final_path, reused=True)

        verify_sealed_snapshot(final_path, store_path, final_digest)
        return SealedSnapshot(final_digest, final_path, reused=False)
    except SnapshotError:
        raise
    except (OSError, ValueError) as exc:
        raise SnapshotError(f"failed to create sealed snapshot: {exc}") from exc
    finally:
        if not published and _lexists(temporary):
            _cleanup_private_tree(temporary)


# A shorter verb is useful at call sites while preserving the explicit public
# constructor name used in documentation and tests.
seal_snapshot = create_sealed_snapshot


__all__ = [
    "SealedSnapshot",
    "SnapshotError",
    "create_sealed_snapshot",
    "seal_snapshot",
    "verify_sealed_snapshot",
]
