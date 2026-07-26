"""Domain-separated deterministic runner receipts for mandatory evidence."""

from __future__ import annotations

import hmac
from dataclasses import asdict, replace
from enum import Enum
from hashlib import sha256
import re
from typing import Any

from .digests import canonical_json_digest
from .models import (
    ComparatorOperator,
    Evidence,
    MeasurementType,
    ProbeSpec,
)


_RECEIPT_DOMAIN = b"proofrail/runner-receipt/v1\0"
_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")


def _normalise(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(key): _normalise(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalise(item) for item in value]
    return value


def probe_spec_payload(probe: ProbeSpec) -> dict[str, object]:
    return _normalise(asdict(probe))


def compute_probe_spec_digest(probe: ProbeSpec) -> str:
    return canonical_json_digest(probe_spec_payload(probe))


def invocation_payload(probe: ProbeSpec) -> dict[str, object]:
    return {
        "runner_id": probe.runner_id,
        "runner_version": probe.runner_version,
        "runner_binary_digest": probe.runner_binary_digest,
        "argv": list(probe.argv),
        "cwd_rel": probe.cwd_rel,
        "timeout_seconds": probe.timeout_seconds,
        "environment_policy_digest": probe.environment_policy_digest,
        "input_bindings": _normalise(asdict(probe)["input_bindings"]),
    }


def compute_invocation_digest(probe: ProbeSpec) -> str:
    return canonical_json_digest(invocation_payload(probe))


def runner_receipt_payload(evidence: Evidence) -> dict[str, object]:
    payload = asdict(evidence)
    payload.pop("runner_receipt_mac", None)
    return _normalise(payload)


def _receipt_mac(evidence: Evidence, key: bytes) -> str:
    payload_digest = canonical_json_digest(runner_receipt_payload(evidence)).encode(
        "ascii"
    )
    return "hmac-sha256:" + hmac.new(
        key, _RECEIPT_DOMAIN + payload_digest, sha256
    ).hexdigest()


def sign_runner_receipt(evidence: Evidence, key: bytes) -> Evidence:
    if not key:
        raise ValueError("runner key must not be empty")
    unsigned = replace(evidence, runner_receipt_mac="")
    return replace(unsigned, runner_receipt_mac=_receipt_mac(unsigned, key))


def verify_runner_receipt(evidence: Evidence, key: bytes) -> bool:
    if not key or not evidence.runner_receipt_mac:
        return False
    return hmac.compare_digest(
        evidence.runner_receipt_mac,
        _receipt_mac(replace(evidence, runner_receipt_mac=""), key),
    )


def comparator_passes(probe: ProbeSpec, evidence: Evidence) -> bool:
    comparator = probe.comparator
    value = evidence.measurement_value
    expected = comparator.expected_value
    if evidence.measurement_name != comparator.measurement_name:
        raise ValueError("measurement name does not match probe comparator")
    if comparator.expected_type is MeasurementType.BOOLEAN:
        if type(value) is not bool or type(expected) is not bool:
            raise ValueError("boolean comparator requires boolean values")
    elif comparator.expected_type is MeasurementType.INTEGER:
        if type(value) is not int or type(expected) is not int:
            raise ValueError("integer comparator requires integer values")
    elif comparator.expected_type is MeasurementType.STRING:
        if type(value) is not str or type(expected) is not str:
            raise ValueError("string comparator requires string values")
    elif comparator.expected_type is MeasurementType.DIGEST:
        if (
            type(value) is not str
            or type(expected) is not str
            or not _SHA256.fullmatch(value)
            or not _SHA256.fullmatch(expected)
        ):
            raise ValueError("digest comparator requires SHA-256 digest values")
    else:  # pragma: no cover - runtime schema validation should catch this first.
        raise ValueError("unsupported measurement type")

    if comparator.operator is ComparatorOperator.EQUALS:
        return value == expected
    if comparator.operator is ComparatorOperator.INTEGER_LTE:
        if comparator.expected_type is not MeasurementType.INTEGER:
            raise ValueError("integer_lte requires integer type")
        return value <= expected
    if comparator.operator is ComparatorOperator.INTEGER_GTE:
        if comparator.expected_type is not MeasurementType.INTEGER:
            raise ValueError("integer_gte requires integer type")
        return value >= expected
    raise ValueError("unsupported comparator operator")
