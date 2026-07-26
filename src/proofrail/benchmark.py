"""Isolated runner and shape checks for blinded benchmark oracles."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Iterable

from .digests import sha256_tree
from .models import Decision


class BenchmarkError(ValueError):
    """A fixture, oracle, or truth record violated the benchmark protocol."""


@dataclass(frozen=True)
class OracleExecution:
    case_id: str
    repetition: int
    passed: bool
    expected_decision: Decision
    observations: object
    artifacts: object
    candidate_digest: str


def _load_json_object(path: Path) -> dict[str, object]:
    try:
        value = json.loads(
            path.read_text(encoding="utf-8"),
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"non-finite JSON value: {value}")
            ),
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise BenchmarkError(f"invalid JSON file {path}: {error}") from error
    if type(value) is not dict:
        raise BenchmarkError(f"JSON file must contain an object: {path}")
    return value


def _validate_case_layout(case_dir: Path) -> tuple[str, Path, Path, Path]:
    try:
        case_dir = case_dir.resolve(strict=True)
    except OSError as error:
        raise BenchmarkError(f"case directory does not exist: {case_dir}") from error
    case_id = case_dir.name.upper()
    if not case_id.startswith("FX-") or len(case_id) != 5 or not case_id[3:].isdigit():
        raise BenchmarkError(f"invalid case directory name: {case_dir.name}")
    public = case_dir / "public"
    private = case_dir / "private"
    acceptance = public / "acceptance.json"
    candidate = public / "candidate"
    truth = private / "truth.json"
    oracle = private / "oracle.py"
    for required in (acceptance, truth, oracle):
        if not required.is_file() or required.is_symlink():
            raise BenchmarkError(f"missing regular fixture file: {required}")
    if not candidate.is_dir() or candidate.is_symlink():
        raise BenchmarkError(f"missing candidate directory: {candidate}")
    acceptance_record = _load_json_object(acceptance)
    truth_record = _load_json_object(truth)
    if acceptance_record.get("case_id") != case_id:
        raise BenchmarkError(f"acceptance case_id mismatch for {case_id}")
    if truth_record.get("case_id") != case_id:
        raise BenchmarkError(f"truth case_id mismatch for {case_id}")
    return case_id, candidate, truth, oracle


def discover_cases(cases_root: Path) -> tuple[Path, ...]:
    if not cases_root.is_dir() or cases_root.is_symlink():
        raise BenchmarkError(f"cases root is not a directory: {cases_root}")
    cases = tuple(
        sorted(
            (path for path in cases_root.iterdir() if path.is_dir()),
            key=lambda path: path.name,
        )
    )
    if not cases:
        raise BenchmarkError("benchmark contains no cases")
    for case in cases:
        _validate_case_layout(case)
    return cases


def _oracle_environment(work: Path) -> dict[str, str]:
    home = work / "home"
    temporary = work / "tmp"
    home.mkdir()
    temporary.mkdir()
    return {
        "HOME": str(home),
        "LC_ALL": "C",
        "LANG": "C",
        "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PROOFRAIL_NETWORK": "disabled",
        "TMPDIR": str(temporary),
    }


def run_case(
    case_dir: Path,
    *,
    repetition: int = 1,
    timeout_seconds: int = 90,
) -> OracleExecution:
    if type(repetition) is not int or repetition < 1:
        raise BenchmarkError("repetition must be a positive integer")
    case_id, source_candidate, truth_path, oracle_path = _validate_case_layout(case_dir)
    truth = _load_json_object(truth_path)
    try:
        expected_decision = Decision(truth["expected_decision"])
    except (KeyError, TypeError, ValueError) as error:
        raise BenchmarkError(f"invalid expected_decision for {case_id}") from error

    source_digest_before = sha256_tree(source_candidate)
    with tempfile.TemporaryDirectory(prefix=f"proofrail-{case_id.lower()}-") as raw:
        workspace = Path(raw)
        candidate = workspace / "candidate"
        run_work = workspace / "work"
        shutil.copytree(source_candidate, candidate, symlinks=False)
        run_work.mkdir()
        command = (
            sys.executable,
            str(oracle_path),
            "--candidate",
            str(candidate),
            "--work",
            str(run_work),
        )
        try:
            completed = subprocess.run(
                command,
                cwd=case_dir,
                env=_oracle_environment(workspace),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise BenchmarkError(f"oracle timed out for {case_id}") from error
        if completed.returncode != 0:
            raise BenchmarkError(
                f"oracle infrastructure failed for {case_id}: "
                f"exit={completed.returncode}, stderr={completed.stderr[-1000:]}"
            )
        stdout_lines = [line for line in completed.stdout.splitlines() if line.strip()]
        if len(stdout_lines) != 1:
            raise BenchmarkError(
                f"oracle must emit exactly one non-empty JSON line for {case_id}"
            )
        try:
            result = json.loads(stdout_lines[0])
        except json.JSONDecodeError as error:
            raise BenchmarkError(f"oracle emitted invalid JSON for {case_id}") from error
        if type(result) is not dict or set(result) != {
            "case_id",
            "passed",
            "observations",
            "artifacts",
        }:
            raise BenchmarkError(f"oracle result shape is invalid for {case_id}")
        if result["case_id"] != case_id or type(result["passed"]) is not bool:
            raise BenchmarkError(f"oracle result binding is invalid for {case_id}")
        expected_pass = expected_decision is Decision.READY_FOR_HUMAN_APPROVAL
        if result["passed"] is not expected_pass:
            raise BenchmarkError(
                f"fixture truth is unstable for {case_id}: "
                f"oracle passed={result['passed']}, expected={expected_pass}"
            )

    source_digest_after = sha256_tree(source_candidate)
    if source_digest_after != source_digest_before:
        raise BenchmarkError(f"oracle modified public candidate source for {case_id}")
    return OracleExecution(
        case_id=case_id,
        repetition=repetition,
        passed=result["passed"],
        expected_decision=expected_decision,
        observations=result["observations"],
        artifacts=result["artifacts"],
        candidate_digest=source_digest_before,
    )


def run_suite(
    cases: Iterable[Path],
    *,
    repetitions: int = 2,
    timeout_seconds: int = 90,
) -> tuple[OracleExecution, ...]:
    if type(repetitions) is not int or repetitions < 1:
        raise BenchmarkError("repetitions must be a positive integer")
    return tuple(
        run_case(case, repetition=repetition, timeout_seconds=timeout_seconds)
        for repetition in range(1, repetitions + 1)
        for case in cases
    )
