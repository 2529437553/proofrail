"""Durable, single-use run nonces bound to one exact ProofRail attempt.

The registry deliberately keeps coordination local and dependency-free.  Every
read/modify/write transaction is protected by a sidecar ``fcntl`` lock, while
the JSON state file itself is replaced atomically.  Only a SHA-256 digest of a
nonce is persisted; the bearer nonce is returned once to the caller.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import secrets
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Mapping


_STATE_VERSION = 1
_NONCE_BYTES = 32
_DIGEST_PREFIX = "sha256:"
_DIGEST_HEX_LENGTH = 64
_BINDING_NAMES = (
    "run_id",
    "contract_digest",
    "candidate_digest",
    "team_manifest_digest",
    "environment_digest",
    "branch_attempt",
)
_RECORD_NAMES = frozenset((*_BINDING_NAMES, "consumed"))


class RunNonceRegistry:
    """Issue and atomically consume high-entropy, attempt-bound nonces.

    Invalid argument types or empty fields raise ``TypeError``/``ValueError``.
    ``consume`` returns ``False`` for a valid but unknown nonce, any binding
    mismatch, or a replay.  A mismatch never consumes the nonce.
    """

    def __init__(self, state_path: str | os.PathLike[str]) -> None:
        if isinstance(state_path, bool) or not isinstance(state_path, (str, os.PathLike)):
            raise TypeError("state_path must be a string or path-like object")
        path = Path(state_path)
        if not path.name:
            raise ValueError("state_path must name a file")
        self._state_path = path
        self._lock_path = path.with_name(f"{path.name}.lock")

    def issue(
        self,
        *,
        run_id: str,
        contract_digest: str,
        candidate_digest: str,
        team_manifest_digest: str,
        environment_digest: str,
        branch_attempt: int,
    ) -> str:
        """Return a new 256-bit nonce bound to the supplied run attempt."""

        binding = _validated_binding(
            run_id=run_id,
            contract_digest=contract_digest,
            candidate_digest=candidate_digest,
            team_manifest_digest=team_manifest_digest,
            environment_digest=environment_digest,
            branch_attempt=branch_attempt,
        )
        with self._exclusive_lock():
            state = self._load_state()
            records = state["records"]
            # A collision is fantastically unlikely, but checking makes the
            # uniqueness property explicit instead of probabilistic at use.
            for _ in range(128):
                nonce = secrets.token_urlsafe(_NONCE_BYTES)
                nonce_digest = _nonce_digest(nonce)
                if nonce_digest not in records:
                    records[nonce_digest] = {**binding, "consumed": False}
                    self._write_state(state)
                    return nonce
            raise RuntimeError("could not generate a unique run nonce")

    def consume(
        self,
        nonce: str,
        *,
        run_id: str,
        contract_digest: str,
        candidate_digest: str,
        team_manifest_digest: str,
        environment_digest: str,
        branch_attempt: int,
    ) -> bool:
        """Consume ``nonce`` once, only when every supplied binding matches."""

        nonce = _validated_text("nonce", nonce)
        binding = _validated_binding(
            run_id=run_id,
            contract_digest=contract_digest,
            candidate_digest=candidate_digest,
            team_manifest_digest=team_manifest_digest,
            environment_digest=environment_digest,
            branch_attempt=branch_attempt,
        )
        with self._exclusive_lock():
            state = self._load_state()
            record = state["records"].get(_nonce_digest(nonce))
            if record is None or record["consumed"]:
                return False
            if any(record[name] != value for name, value in binding.items()):
                return False
            record["consumed"] = True
            self._write_state(state)
            return True

    @contextmanager
    def _exclusive_lock(self) -> Iterator[None]:
        parent = self._state_path.parent
        if not parent.is_dir():
            raise FileNotFoundError(f"registry directory does not exist: {parent}")
        flags = os.O_RDWR | os.O_CREAT
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self._lock_path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("registry lock path must be a regular file")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _load_state(self) -> dict[str, object]:
        if not self._state_path.exists():
            return {"version": _STATE_VERSION, "records": {}}

        flags = os.O_RDONLY
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self._state_path, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("registry state path must be a regular file")
            with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as stream:
                try:
                    state = json.load(stream)
                except (UnicodeDecodeError, json.JSONDecodeError) as error:
                    raise ValueError("registry state is not valid JSON") from error
        finally:
            os.close(fd)
        _validate_state(state)
        return state

    def _write_state(self, state: Mapping[str, object]) -> None:
        _validate_state(state)
        parent = self._state_path.parent
        fd, temporary_name = tempfile.mkstemp(
            dir=parent,
            prefix=f".{self._state_path.name}.",
            suffix=".tmp",
        )
        try:
            os.fchmod(fd, 0o600)
            payload = json.dumps(
                state,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(fd)
            os.replace(temporary_name, self._state_path)
            directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            os.close(fd)
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass


def _validated_binding(
    *,
    run_id: str,
    contract_digest: str,
    candidate_digest: str,
    team_manifest_digest: str,
    environment_digest: str,
    branch_attempt: int,
) -> dict[str, object]:
    binding: dict[str, object] = {
        "run_id": _validated_text("run_id", run_id),
        "contract_digest": _validated_digest("contract_digest", contract_digest),
        "candidate_digest": _validated_digest("candidate_digest", candidate_digest),
        "team_manifest_digest": _validated_digest(
            "team_manifest_digest", team_manifest_digest
        ),
        "environment_digest": _validated_digest("environment_digest", environment_digest),
    }
    if type(branch_attempt) is not int:
        raise TypeError("branch_attempt must be an integer")
    if branch_attempt < 1:
        raise ValueError("branch_attempt must be at least 1")
    binding["branch_attempt"] = branch_attempt
    return binding


def _validated_text(name: str, value: object) -> str:
    if type(value) is not str:
        raise TypeError(f"{name} must be a string")
    if not value or not value.strip():
        raise ValueError(f"{name} must not be empty")
    if value != value.strip() or "\x00" in value:
        raise ValueError(f"{name} must not contain surrounding whitespace or NUL")
    return value


def _validated_digest(name: str, value: object) -> str:
    digest = _validated_text(name, value)
    if not digest.startswith(_DIGEST_PREFIX):
        raise ValueError(f"{name} must be a prefixed lowercase SHA-256 digest")
    hexadecimal = digest[len(_DIGEST_PREFIX) :]
    if len(hexadecimal) != _DIGEST_HEX_LENGTH or any(
        character not in "0123456789abcdef" for character in hexadecimal
    ):
        raise ValueError(f"{name} must be a prefixed lowercase SHA-256 digest")
    return digest


def _nonce_digest(nonce: str) -> str:
    return _DIGEST_PREFIX + hashlib.sha256(nonce.encode("utf-8")).hexdigest()


def _validate_state(state: object) -> None:
    if type(state) is not dict or set(state) != {"version", "records"}:
        raise ValueError("registry state has an invalid shape")
    if type(state["version"]) is not int or state["version"] != _STATE_VERSION:
        raise ValueError("registry state has an unsupported version")
    records = state["records"]
    if type(records) is not dict:
        raise ValueError("registry records must be an object")
    for nonce_digest, record in records.items():
        _validated_digest("nonce digest", nonce_digest)
        if type(record) is not dict or set(record) != _RECORD_NAMES:
            raise ValueError("registry record has an invalid shape")
        _validated_binding(
            run_id=record["run_id"],
            contract_digest=record["contract_digest"],
            candidate_digest=record["candidate_digest"],
            team_manifest_digest=record["team_manifest_digest"],
            environment_digest=record["environment_digest"],
            branch_attempt=record["branch_attempt"],
        )
        if type(record["consumed"]) is not bool:
            raise ValueError("record consumed flag must be a boolean")
