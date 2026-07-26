"""Candidate-bound, domain-separated Gate decision attestations."""

from __future__ import annotations

import hmac
from dataclasses import replace
from hashlib import sha256

from .digests import canonical_json_digest
from .models import GateResult


_RESULT_DOMAIN = b"proofrail/gate-result/v1\0"


def result_payload(result: GateResult) -> dict[str, object]:
    return {
        "gate_id": result.gate_id,
        "run_id": result.run_id,
        "run_nonce": result.run_nonce,
        "contract_digest": result.contract_digest,
        "candidate_digest": result.candidate_digest,
        "evidence_digest": result.evidence_digest,
        "output_manifest_digests": list(result.output_manifest_digests),
        "outcome": result.outcome.value,
        "reason_codes": list(result.reason_codes),
        "blocking_findings": list(result.blocking_findings),
        "missing_criteria": list(result.missing_criteria),
        "invalid_evidence": list(result.invalid_evidence),
    }


def sign_gate_result(result: GateResult, key: bytes) -> GateResult:
    if not key:
        raise ValueError("gate signing key must not be empty")
    unsigned = replace(result, result_digest="", result_mac="")
    digest = canonical_json_digest(result_payload(unsigned))
    mac = "hmac-sha256:" + hmac.new(
        key,
        _RESULT_DOMAIN + digest.encode("ascii"),
        sha256,
    ).hexdigest()
    return replace(unsigned, result_digest=digest, result_mac=mac)


def verify_gate_result(result: GateResult, key: bytes) -> bool:
    if not key:
        return False
    expected = sign_gate_result(
        replace(result, result_digest="", result_mac=""),
        key,
    )
    return hmac.compare_digest(
        expected.result_digest, result.result_digest
    ) and hmac.compare_digest(expected.result_mac, result.result_mac)
