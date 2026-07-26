"""Canonical bindings and HMAC attestations for trusted Gate inputs."""

from __future__ import annotations

import hmac
from dataclasses import asdict, replace
from enum import Enum
from hashlib import sha256
from typing import Any, Iterable

from .digests import canonical_json_digest
from .models import (
    Challenge,
    Contract,
    ContractApproval,
    Evidence,
    Finding,
    OutputManifest,
    RecordBinding,
    TeamManifest,
)
from .receipts import probe_spec_payload


def _normalise(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(key): _normalise(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalise(item) for item in value]
    return value


def contract_payload(contract: Contract) -> dict[str, object]:
    criteria = []
    for criterion in sorted(contract.criteria, key=lambda item: item.criterion_id):
        requirements = [
            {
                "verifier": requirement.verifier.value,
                "kinds": sorted(requirement.kinds),
                "probe_ids": sorted(requirement.probe_ids),
            }
            for requirement in sorted(
                criterion.evidence_requirements,
                key=lambda item: item.verifier.value,
            )
        ]
        criteria.append(
            {
                "criterion_id": criterion.criterion_id,
                "statement": criterion.statement,
                "severity_on_fail": criterion.severity_on_fail.value,
                "evidence_requirements": requirements,
                "mandatory": criterion.mandatory,
            }
        )
    return {
        "contract_id": contract.contract_id,
        "approved": contract.approved,
        "criteria": criteria,
        "probes": [
            probe_spec_payload(probe)
            for probe in sorted(contract.probes, key=lambda item: item.probe_id)
        ],
        "unresolved_ambiguities": sorted(contract.unresolved_ambiguities),
    }


def compute_contract_digest(contract: Contract) -> str:
    return canonical_json_digest(contract_payload(contract))


def _approval_payload(approval: ContractApproval) -> dict[str, str]:
    return {
        "authority_id": approval.authority_id,
        "contract_id": approval.contract_id,
        "contract_digest": approval.contract_digest,
        "approved_at": approval.approved_at,
        "nonce": approval.nonce,
    }


def _mac(payload: object, key: bytes) -> str:
    digest = canonical_json_digest(payload).encode("ascii")
    return "hmac-sha256:" + hmac.new(key, digest, sha256).hexdigest()


def make_contract_approval(
    *,
    authority_id: str,
    contract_id: str,
    contract_digest: str,
    approved_at: str,
    nonce: str,
    key: bytes,
) -> ContractApproval:
    unsigned = ContractApproval(
        authority_id=authority_id,
        contract_id=contract_id,
        contract_digest=contract_digest,
        approved_at=approved_at,
        nonce=nonce,
        approval_mac="",
    )
    return replace(unsigned, approval_mac=_mac(_approval_payload(unsigned), key))


def verify_contract_approval(approval: ContractApproval, key: bytes) -> bool:
    expected = _mac(_approval_payload(approval), key)
    return hmac.compare_digest(expected, approval.approval_mac)


def team_manifest_payload(manifest: TeamManifest) -> dict[str, object]:
    return {
        "manager_id": manifest.manager_id,
        "agents": [
            {
                "agent_id": item.agent_id,
                "role": item.role.value,
                "output_prefix": item.output_prefix,
            }
            for item in sorted(manifest.agents, key=lambda agent: agent.agent_id)
        ],
    }


def compute_team_manifest_digest(manifest: TeamManifest) -> str:
    return canonical_json_digest(team_manifest_payload(manifest))


def compute_record_digest(record: Evidence | Finding | Challenge) -> str:
    return canonical_json_digest(_normalise(asdict(record)))


def _manifest_payload(manifest: OutputManifest) -> dict[str, object]:
    return {
        "manifest_id": manifest.manifest_id,
        "run_id": manifest.run_id,
        "run_nonce": manifest.run_nonce,
        "contract_digest": manifest.contract_digest,
        "candidate_digest": manifest.candidate_digest,
        "agent_id": manifest.agent_id,
        "role": manifest.role.value,
        "branch_attempt": manifest.branch_attempt,
        "environment_digest": manifest.environment_digest,
        "status": manifest.status.value,
        "evidence_bindings": _normalise(asdict(manifest)["evidence_bindings"]),
        "finding_bindings": _normalise(asdict(manifest)["finding_bindings"]),
        "challenge_bindings": _normalise(asdict(manifest)["challenge_bindings"]),
        "input_manifest_digests": sorted(manifest.input_manifest_digests),
    }


def compute_output_manifest_digest(manifest: OutputManifest) -> str:
    return canonical_json_digest(_manifest_payload(manifest))


def make_output_manifest(
    *,
    manifest_id: str,
    run_id: str,
    run_nonce: str,
    contract_digest: str,
    candidate_digest: str,
    agent_id: str,
    role,
    branch_attempt: int,
    environment_digest: str,
    status,
    evidence: Iterable[Evidence] = (),
    findings: Iterable[Finding] = (),
    challenges: Iterable[Challenge] = (),
    input_manifest_digests: Iterable[str] = (),
    key: bytes,
) -> OutputManifest:
    evidence_bindings = tuple(
        RecordBinding(item.evidence_id, compute_record_digest(item))
        for item in sorted(evidence, key=lambda record: record.evidence_id)
    )
    finding_bindings = tuple(
        RecordBinding(item.finding_id, compute_record_digest(item))
        for item in sorted(findings, key=lambda record: record.finding_id)
    )
    challenge_bindings = tuple(
        RecordBinding(item.challenge_id, compute_record_digest(item))
        for item in sorted(challenges, key=lambda record: record.challenge_id)
    )
    unsigned = OutputManifest(
        manifest_id=manifest_id,
        run_id=run_id,
        run_nonce=run_nonce,
        contract_digest=contract_digest,
        candidate_digest=candidate_digest,
        agent_id=agent_id,
        role=role,
        branch_attempt=branch_attempt,
        environment_digest=environment_digest,
        status=status,
        evidence_bindings=evidence_bindings,
        finding_bindings=finding_bindings,
        challenge_bindings=challenge_bindings,
        input_manifest_digests=tuple(sorted(input_manifest_digests)),
        manifest_digest="",
        manifest_mac="",
    )
    digest = compute_output_manifest_digest(unsigned)
    with_digest = replace(unsigned, manifest_digest=digest)
    return replace(with_digest, manifest_mac=_mac(_manifest_payload(with_digest), key))


def verify_output_manifest(manifest: OutputManifest, key: bytes) -> bool:
    expected_digest = compute_output_manifest_digest(manifest)
    if not hmac.compare_digest(expected_digest, manifest.manifest_digest):
        return False
    expected_mac = _mac(_manifest_payload(manifest), key)
    return hmac.compare_digest(expected_mac, manifest.manifest_mac)
