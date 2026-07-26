# ProofRail

ProofRail is an experimental, provider-neutral evidence gate for AI-generated
deliverables and agent actions.

It turns “this is ready” into a deterministic decision bound to:

- an approved acceptance contract;
- an exact, content-addressed candidate snapshot;
- role-separated technical and fresh-user evidence;
- trusted runner receipts and a single-use run nonce;
- unresolved findings and evidence challenges; and
- a signed, candidate-bound gate result.

The gate returns exactly one terminal decision:

- `BLOCKED`
- `NEEDS_HUMAN`
- `READY_FOR_HUMAN_APPROVAL`

`READY_FOR_HUMAN_APPROVAL` is deliberately **not** release authorization.
ProofRail is designed to stop unsafe or weakly evidenced output before a human
approves an external action.

## Why this exists

Agent systems can produce plausible deliverables while still leaking local
paths, overstating claims, reusing stale evidence, omitting failure recovery, or
passing their own self-authored checks. ProofRail separates the promise,
evidence production, evidence challenge, and final deterministic decision.

```mermaid
flowchart LR
    A["Approved acceptance contract"] --> G["ProofRail gate"]
    B["Sealed candidate digest"] --> G
    C["White-box evidence"] --> G
    D["Fresh-user journey evidence"] --> G
    E["Challenges and findings"] --> G
    F["Trusted runner receipts"] --> G
    G --> H["BLOCKED"]
    G --> I["NEEDS_HUMAN"]
    G --> J["READY_FOR_HUMAN_APPROVAL"]
```

## Current capabilities

- deterministic, content-addressed directory digests;
- read-only candidate snapshot creation and verification;
- durable single-use run nonces bound to the exact attempt;
- typed contracts, probes, evidence, findings, challenges, and manifests;
- HMAC-bound role and runner attestations;
- fail-closed evidence and manifest verification;
- mandatory white-box and fresh-journey evidence branches;
- bounded evidence challenges;
- provider-neutral subprocess execution with timeouts, capture limits, crash
  recovery, and uniform receipts;
- blinded benchmark materialization and deterministic scoring;
- JSON Schemas for the external record formats.

The public core has no third-party runtime dependency and currently passes 100
offline unit tests.

## Quick start

Requirements: Python 3.11 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

The tests are executable examples of the complete contract, snapshot,
attestation, evidence, challenge, and gate flows. Start with:

- `tests/test_gate.py`
- `tests/test_execution.py`
- `tests/test_snapshot.py`

## JSON Schema resources

Source checkouts expose the external record schemas in [`schemas/`](schemas/).
Installed wheels carry the same 10 files under `proofrail/schemas/`; load them
without relying on a machine-specific path:

```python
from importlib.resources import files

result_schema = files("proofrail").joinpath(
    "schemas", "result.schema.json"
).read_text(encoding="utf-8")
```

## Core flow

1. Define observable acceptance criteria and deterministic probes.
2. Approve and digest the contract.
3. Seal the candidate into a content-addressed snapshot.
4. Issue a single-use run nonce bound to the contract, candidate, team,
   environment, and attempt.
5. Collect independently produced white-box and fresh-user evidence.
6. Bind evidence and findings into role-signed output manifests.
7. Challenge contradictions or missing proof.
8. Evaluate with `proofrail.gate.evaluate_gate`.
9. Verify the signed `GateResult` before any human release decision.

See [Architecture](docs/architecture.md) for the trust model and
[Open-source scope](docs/open-source-scope.md) for what is intentionally absent
from this repository.

## What this release does not claim

This is a research-grade offline core, not a finished hosted product.

- It does not call a model provider.
- It does not deploy, publish, submit forms, or mutate customer systems.
- It does not make prompts into access-control boundaries.
- It does not prove that evidence producers are independent unless keys,
  processes, permissions, and environments are independently controlled.
- It does not include private benchmark oracles, internal run evidence,
  credentials, deployment configuration, or vendor-derived binaries.
- It has not yet established long-duration production reliability, universal
  platform compatibility, customer adoption, or willingness to pay.

## Best-fit use cases

- release gates for AI-produced reports, slide decks, and data packages;
- human approval gates before agents perform external mutations;
- auditable research and backtest acceptance;
- software release and operational change evidence;
- privacy, provenance, and failure-recovery checks for high-cost deliverables.

For low-risk chat or disposable content, the full gate may be unnecessarily
heavy. A production product should support risk-tiered assurance levels.

## License

ProofRail is available under the [Apache License 2.0](LICENSE).

## Security

Read [SECURITY.md](SECURITY.md) before using ProofRail for a security-sensitive
workflow. HMAC attestations provide integrity only when signing keys and
authorities are genuinely separated.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
