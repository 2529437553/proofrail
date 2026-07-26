"""Canonical SHA-256 helpers with strict file-type and symlink safeguards."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any, Iterable


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    before = path.lstat()
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise ValueError(f"expected regular non-symlink file: {path}")
    digest = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_dev != before.st_dev
            or opened.st_ino != before.st_ino
        ):
            raise ValueError(f"file changed while opening: {path}")
        total = 0
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                total += len(chunk)
                digest.update(chunk)
        after = os.fstat(descriptor)
        if (
            total != before.st_size
            or after.st_size != before.st_size
            or after.st_mtime_ns != before.st_mtime_ns
            or stat.S_IMODE(after.st_mode) != stat.S_IMODE(before.st_mode)
        ):
            raise ValueError(f"file changed while hashing: {path}")
    finally:
        os.close(descriptor)
    return "sha256:" + digest.hexdigest()


def _walk_tree_entries(root: Path, ignored: set[str]) -> list[tuple[Path, bool]]:
    entries_found: list[tuple[Path, bool]] = []

    def visit(directory: Path) -> None:
        with os.scandir(directory) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                if entry.name in ignored:
                    continue
                metadata = entry.stat(follow_symlinks=False)
                path = Path(entry.path)
                if stat.S_ISLNK(metadata.st_mode):
                    raise ValueError(f"tree contains symlink: {path}")
                if stat.S_ISDIR(metadata.st_mode):
                    entries_found.append((path, True))
                    visit(path)
                elif stat.S_ISREG(metadata.st_mode):
                    entries_found.append((path, False))
                else:
                    raise ValueError(f"tree contains special file: {path}")

    visit(root)
    return entries_found


def sha256_tree(root: Path, *, ignored_names: Iterable[str] = ()) -> str:
    if root.is_symlink():
        raise ValueError(f"tree root is a symlink: {root}")
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"tree root is not a directory: {root}")
    ignored = set(ignored_names)
    digest = hashlib.sha256()
    for path, is_directory in _walk_tree_entries(root, ignored):
        metadata = path.lstat()
        relative = path.relative_to(root).as_posix().encode("utf-8")
        mode = stat.S_IMODE(metadata.st_mode).to_bytes(4, "big")
        digest.update(b"D" if is_directory else b"F")
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(mode)
        if not is_directory:
            content_digest = sha256_file(path).encode("ascii")
            digest.update(metadata.st_size.to_bytes(8, "big"))
            digest.update(content_digest)
    return "sha256:" + digest.hexdigest()


def canonical_json_digest(value: Any) -> str:
    payload = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return sha256_bytes(payload)


def resolve_evidence_locator(root: Path, locator: str) -> Path:
    locator_path = Path(locator)
    if not locator or locator_path.is_absolute():
        raise ValueError("evidence locator must be a non-empty relative path")
    if any(part in {"", ".", ".."} for part in locator_path.parts):
        raise ValueError("evidence locator contains an unsafe path component")
    if root.is_symlink():
        raise ValueError("evidence root cannot be a symlink")
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("evidence root is not a directory")

    current = root
    for index, part in enumerate(locator_path.parts):
        current = current / part
        metadata = current.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            raise ValueError("evidence locator traverses a symlink")
        is_last = index == len(locator_path.parts) - 1
        if is_last and not stat.S_ISREG(metadata.st_mode):
            raise ValueError("evidence locator is not a regular file")
        if not is_last and not stat.S_ISDIR(metadata.st_mode):
            raise ValueError("evidence locator parent is not a directory")
    return current
