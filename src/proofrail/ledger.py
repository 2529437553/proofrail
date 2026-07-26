"""Tamper-evident, actor-attested event ledger.

The chain and per-actor HMAC detect edits in this prototype. They do not make a
local JSONL file immutable; production still needs protected key storage and an
external checkpoint or object-versioning policy.
"""

from __future__ import annotations

import hmac
import json
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Iterable, Mapping

from .digests import canonical_json_digest


GENESIS_HASH = "sha256:" + ("0" * 64)


def _without(record: Mapping[str, object], *keys: str) -> dict[str, object]:
    return {key: value for key, value in record.items() if key not in keys}


def _actor_mac(record: Mapping[str, object], key: bytes) -> str:
    payload = canonical_json_digest(
        _without(record, "actor_mac", "event_hash")
    ).encode("ascii")
    return "hmac-sha256:" + hmac.new(key, payload, sha256).hexdigest()


def _record_hash(record: Mapping[str, object]) -> str:
    return canonical_json_digest(_without(record, "event_hash"))


@dataclass
class EventLedger:
    path: Path

    def append(
        self,
        event: Mapping[str, object],
        *,
        signing_key: bytes,
    ) -> Mapping[str, object]:
        records = list(self.read())
        chain_ok, reason = verify_event_chain(records)
        if not chain_ok:
            raise ValueError(f"cannot append to invalid event chain: {reason}")
        previous_hash = records[-1]["event_hash"] if records else GENESIS_HASH
        record = _without(
            dict(event),
            "seq",
            "previous_event_hash",
            "actor_mac",
            "event_hash",
        )
        record["seq"] = len(records) + 1
        record["previous_event_hash"] = previous_hash
        record["actor_mac"] = _actor_mac(record, signing_key)
        record["event_hash"] = _record_hash(record)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True))
            handle.write("\n")
            handle.flush()
        return record

    def read(self) -> Iterable[Mapping[str, object]]:
        if not self.path.exists():
            return ()
        records = []
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    records.append(json.loads(line))
        return tuple(records)


def verify_event_chain(records: Iterable[Mapping[str, object]]) -> tuple[bool, str | None]:
    previous_hash = GENESIS_HASH
    expected_seq = 1
    for record in records:
        if record.get("seq") != expected_seq:
            return False, "EVENT_SEQUENCE_INVALID"
        if record.get("previous_event_hash") != previous_hash:
            return False, "EVENT_PREVIOUS_HASH_INVALID"
        if record.get("event_hash") != _record_hash(record):
            return False, "EVENT_HASH_INVALID"
        previous_hash = str(record["event_hash"])
        expected_seq += 1
    return True, None


def verify_event_actor(record: Mapping[str, object], key: bytes) -> bool:
    supplied = record.get("actor_mac")
    if not isinstance(supplied, str):
        return False
    return hmac.compare_digest(supplied, _actor_mac(record, key))
