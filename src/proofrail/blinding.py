"""Materialize public-only benchmark suites under fresh opaque case aliases."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
from typing import Any

from .benchmark import BenchmarkError, discover_cases
from .digests import sha256_tree


_ALIAS_PATTERN = re.compile(r"CASE-[0-9A-F]{12}\Z")
_SOURCE_CASE_PATTERN = re.compile(rb"(?<![a-z0-9])fx-[0-9]{2}(?![a-z0-9])")
_PRIVATE_MARKER_PATTERN = re.compile(
    rb"(?<![a-z0-9])(truth|oracle|private)(?![a-z0-9])"
)
_TRANSIENT_DIRECTORY_NAMES = {
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}
_TRANSIENT_FILE_NAMES = {".DS_Store"}
_SCAN_OVERLAP_BYTES = 64


def _resolved_prospective(path: Path) -> Path:
    try:
        return path.resolve(strict=False)
    except OSError as error:
        raise BenchmarkError(f"cannot resolve destination path {path}: {error}") from error


def _require_destination_isolation(
    public_output: Path,
    private_mapping: Path,
    protected_roots: tuple[Path, ...],
) -> None:
    public_resolved = _resolved_prospective(public_output)
    mapping_resolved = _resolved_prospective(private_mapping)
    if (
        public_resolved == mapping_resolved
        or public_resolved in mapping_resolved.parents
        or mapping_resolved in public_resolved.parents
    ):
        raise BenchmarkError(
            "private mapping and public output must not overlap or contain one another"
        )
    for protected in protected_roots:
        protected_resolved = protected.resolve(strict=True)
        for label, destination in (
            ("public output", public_resolved),
            ("private mapping", mapping_resolved),
        ):
            if (
                destination == protected_resolved
                or destination in protected_resolved.parents
                or protected_resolved in destination.parents
            ):
                raise BenchmarkError(
                    f"{label} must not overlap protected source: {protected}"
                )


def _protected_source_roots(
    cases_root: Path,
    cases: tuple[Path, ...],
) -> tuple[Path, ...]:
    return (cases_root.resolve(strict=True),) + tuple(
        (case / "public").resolve(strict=True) for case in cases
    )


def _verify_source_digest(cases_root: Path, expected: str) -> None:
    try:
        observed = sha256_tree(cases_root)
    except (OSError, ValueError) as error:
        raise BenchmarkError(f"cannot verify frozen source tree: {error}") from error
    if observed != expected:
        raise BenchmarkError("blinding materializer modified frozen source tree")


def _copy_ignore(_directory: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in names:
        if (
            name in _TRANSIENT_DIRECTORY_NAMES
            or name in _TRANSIENT_FILE_NAMES
            or name.endswith((".pyc", ".pyo"))
        ):
            ignored.add(name)
    return ignored


def _rewrite_source_identifier(value: Any, source_case_id: str, alias: str) -> Any:
    pattern = re.compile(re.escape(source_case_id), flags=re.IGNORECASE)
    if isinstance(value, str):
        return pattern.sub(alias, value)
    if isinstance(value, list):
        return [
            _rewrite_source_identifier(item, source_case_id, alias) for item in value
        ]
    if isinstance(value, dict):
        rewritten: dict[str, Any] = {}
        for key, item in value.items():
            if type(key) is not str:
                raise BenchmarkError("acceptance object keys must be strings")
            rewritten_key = pattern.sub(alias, key)
            if rewritten_key in rewritten:
                raise BenchmarkError(
                    "source identifier rewrite created duplicate acceptance keys"
                )
            rewritten[rewritten_key] = _rewrite_source_identifier(
                item, source_case_id, alias
            )
        return rewritten
    return value


def _path_has_private_marker(path: Path) -> bool:
    encoded = path.as_posix().lower().encode("utf-8", errors="surrogateescape")
    return bool(
        _SOURCE_CASE_PATTERN.search(encoded)
        or _PRIVATE_MARKER_PATTERN.search(encoded)
    )


def _file_has_private_marker(path: Path) -> bool:
    tail = b""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise BenchmarkError(f"blinded suite contains non-regular file: {path}")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                scanned = tail + chunk.lower()
                if (
                    _SOURCE_CASE_PATTERN.search(scanned)
                    or _PRIVATE_MARKER_PATTERN.search(scanned)
                ):
                    return True
                tail = scanned[-_SCAN_OVERLAP_BYTES:]
    finally:
        os.close(descriptor)
    return False


def audit_public_suite(
    public_output: Path,
    *,
    expected_aliases: set[str],
) -> dict[str, object]:
    """Fail closed if a materialized public suite reveals private/source markers."""

    if public_output.is_symlink() or not public_output.is_dir():
        raise BenchmarkError(f"public suite is not a regular directory: {public_output}")
    if not expected_aliases or any(
        not _ALIAS_PATTERN.fullmatch(alias) for alias in expected_aliases
    ):
        raise BenchmarkError("expected aliases are empty or not opaque")
    observed_entries = list(public_output.iterdir())
    observed_aliases = {
        path.name
        for path in observed_entries
        if path.is_dir() and not path.is_symlink()
    }
    if len(observed_entries) != len(observed_aliases):
        raise BenchmarkError("public suite root contains a non-directory entry")
    if observed_aliases != expected_aliases:
        raise BenchmarkError("public suite aliases differ from the private mapping")

    file_count = 0
    for alias in sorted(expected_aliases):
        case_root = public_output / alias
        acceptance_path = case_root / "acceptance.json"
        if not acceptance_path.is_file() or acceptance_path.is_symlink():
            raise BenchmarkError(f"blinded case lacks acceptance.json: {alias}")
        try:
            acceptance = json.loads(acceptance_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise BenchmarkError(
                f"invalid blinded acceptance for {alias}: {error}"
            ) from error
        if type(acceptance) is not dict or acceptance.get("case_id") != alias:
            raise BenchmarkError(f"blinded acceptance is not bound to alias: {alias}")

        for path in case_root.rglob("*"):
            relative = path.relative_to(public_output)
            metadata = path.lstat()
            if stat.S_ISLNK(metadata.st_mode):
                raise BenchmarkError(f"blinded suite contains symlink: {relative}")
            if _path_has_private_marker(relative):
                raise BenchmarkError(
                    f"private/source marker leaked in public path: {relative}"
                )
            if stat.S_ISDIR(metadata.st_mode):
                continue
            if not stat.S_ISREG(metadata.st_mode):
                raise BenchmarkError(
                    f"blinded suite contains special file: {relative}"
                )
            if (
                path.name in _TRANSIENT_FILE_NAMES
                or path.name.endswith((".pyc", ".pyo"))
                or any(part in _TRANSIENT_DIRECTORY_NAMES for part in relative.parts)
            ):
                raise BenchmarkError(
                    f"transient runtime artifact leaked into public suite: {relative}"
                )
            if _file_has_private_marker(path):
                raise BenchmarkError(
                    f"private/source marker leaked in public content: {relative}"
                )
            file_count += 1

    return {
        "alias_count": len(expected_aliases),
        "file_count": file_count,
        "public_tree_digest": sha256_tree(public_output),
    }


def materialize_blind_suite(
    cases_root: Path,
    public_output: Path,
    private_mapping: Path,
    *,
    repetition: int,
) -> dict[str, object]:
    """Copy only public material and return the private alias mapping.

    Both destinations must be new.  The mapping is written mode ``0600`` and
    must remain outside every tested Agent's readable mount.
    """

    if type(repetition) is not int or repetition < 1:
        raise BenchmarkError("repetition must be a positive integer")
    if public_output.exists() or os.path.lexists(public_output):
        raise BenchmarkError(f"public output already exists: {public_output}")
    if private_mapping.exists() or os.path.lexists(private_mapping):
        raise BenchmarkError(f"private mapping already exists: {private_mapping}")
    cases = discover_cases(cases_root)
    protected_roots = _protected_source_roots(cases_root, cases)
    _require_destination_isolation(
        public_output,
        private_mapping,
        protected_roots,
    )
    source_suite_digest = sha256_tree(cases_root)
    public_output.parent.mkdir(parents=True, exist_ok=True)
    private_mapping.parent.mkdir(parents=True, exist_ok=True)
    suite_nonce = secrets.token_hex(16)
    entries: list[dict[str, str]] = []
    aliases: set[str] = set()
    public_output.mkdir(mode=0o700)
    try:
        for case in cases:
            source_public = case / "public"
            # Digest traversal rejects links and special files before copying.
            source_digest = sha256_tree(source_public)
            source_case_id = case.name.upper()
            while True:
                alias = "CASE-" + secrets.token_hex(6).upper()
                if alias not in aliases:
                    aliases.add(alias)
                    break
            destination = public_output / alias
            shutil.copytree(
                source_public,
                destination,
                symlinks=False,
                ignore=_copy_ignore,
            )
            acceptance_path = destination / "acceptance.json"
            try:
                acceptance = json.loads(
                    acceptance_path.read_text(encoding="utf-8")
                )
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
                raise BenchmarkError(
                    f"invalid public acceptance for {source_case_id}: {error}"
                ) from error
            if type(acceptance) is not dict:
                raise BenchmarkError(
                    f"public acceptance must contain an object: {source_case_id}"
                )
            acceptance = _rewrite_source_identifier(
                acceptance, source_case_id, alias
            )
            acceptance["case_id"] = alias
            acceptance_path.write_text(
                json.dumps(acceptance, ensure_ascii=False, indent=2, sort_keys=True)
                + "\n",
                encoding="utf-8",
            )
            entries.append(
                {
                    "alias": alias,
                    "source_case_id": source_case_id,
                    "source_public_digest": source_digest,
                    "materialized_public_digest": sha256_tree(destination),
                }
            )
        audit_public_suite(public_output, expected_aliases=aliases)
        mapping = {
            "schema_version": 1,
            "suite_nonce": suite_nonce,
            "repetition": repetition,
            "entries": sorted(entries, key=lambda item: item["alias"]),
        }
        descriptor = os.open(
            private_mapping,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        try:
            payload = (
                json.dumps(mapping, ensure_ascii=False, indent=2, sort_keys=True)
                + "\n"
            ).encode("utf-8")
            remaining = memoryview(payload)
            while remaining:
                written = os.write(descriptor, remaining)
                if written <= 0:
                    raise OSError("private mapping write made no progress")
                remaining = remaining[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except Exception as error:
        if public_output.exists():
            shutil.rmtree(public_output)
        if os.path.lexists(private_mapping):
            private_mapping.unlink(missing_ok=True)
        try:
            _verify_source_digest(cases_root, source_suite_digest)
        except BenchmarkError as source_error:
            raise source_error from error
        raise
    try:
        _verify_source_digest(cases_root, source_suite_digest)
    except BenchmarkError:
        if public_output.exists():
            shutil.rmtree(public_output)
        if os.path.lexists(private_mapping):
            private_mapping.unlink(missing_ok=True)
        raise
    return mapping


def materialize_repetitions(
    cases_root: Path,
    destination_root: Path,
    *,
    repetitions: int = 3,
) -> tuple[dict[str, object], ...]:
    if type(repetitions) is not int or repetitions < 1:
        raise BenchmarkError("repetitions must be a positive integer")
    if destination_root.exists() or os.path.lexists(destination_root):
        raise BenchmarkError(f"destination already exists: {destination_root}")
    cases = discover_cases(cases_root)
    protected_roots = _protected_source_roots(cases_root, cases)
    destination_resolved = _resolved_prospective(destination_root)
    for protected in protected_roots:
        protected_resolved = protected.resolve(strict=True)
        if (
            destination_resolved == protected_resolved
            or destination_resolved in protected_resolved.parents
            or protected_resolved in destination_resolved.parents
        ):
            raise BenchmarkError(
                f"destination root must not overlap protected source: {protected}"
            )
    source_suite_digest = sha256_tree(cases_root)
    destination_root.mkdir(mode=0o700, parents=True)
    mappings: list[dict[str, object]] = []
    try:
        private_root = destination_root / "private-mappings"
        private_root.mkdir(mode=0o700)
        public_root = destination_root / "public-suites"
        public_root.mkdir(mode=0o755)
        all_aliases: set[str] = set()
        for repetition in range(1, repetitions + 1):
            mapping = materialize_blind_suite(
                cases_root,
                public_root / f"repetition-{repetition}",
                private_root / f"repetition-{repetition}.json",
                repetition=repetition,
            )
            aliases = {entry["alias"] for entry in mapping["entries"]}
            if all_aliases.intersection(aliases):
                raise BenchmarkError("opaque alias was reused across repetitions")
            all_aliases.update(aliases)
            mappings.append(mapping)
    except Exception as error:
        shutil.rmtree(destination_root, ignore_errors=True)
        try:
            _verify_source_digest(cases_root, source_suite_digest)
        except BenchmarkError as source_error:
            raise source_error from error
        raise
    try:
        _verify_source_digest(cases_root, source_suite_digest)
    except BenchmarkError:
        shutil.rmtree(destination_root, ignore_errors=True)
        raise
    return tuple(mappings)
