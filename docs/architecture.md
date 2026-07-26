# Architecture

ProofRail separates five concerns that are often collapsed into one agent.

## Components

### Acceptance contract

The contract freezes observable criteria, severity, required verifier roles,
probe specifications, input bindings, and deterministic comparators. An
independent authority approves the exact contract digest.

### Candidate snapshot

The candidate is copied to a content-addressed, read-only snapshot. File modes,
empty directories, byte boundaries, symlinks, and mutations are handled
explicitly so that later evidence cannot silently refer to different bytes.

### Evidence branches

The mandatory branches are:

- **White-box review**, which inspects the candidate and contract;
- **Fresh-user journey**, which exercises the promised recipient experience.

An **Evidence Challenger** can inspect completed branch evidence and request
bounded probes, but cannot modify the candidate or decide the result.

### Attestations and replay control

Contracts, evidence, manifests, events, runner receipts, and results are bound
to explicit digests. A durable run registry issues single-use nonces bound to
the contract, candidate, team, environment, branch attempt, and run identity.

The included HMAC mechanism is suitable for offline prototyping. Production
deployments should isolate keys and authorities, and may replace HMAC with an
appropriate signing service while preserving the signed payload contracts.

### Deterministic gate

The gate validates:

- contract approval and completeness;
- current candidate and environment bindings;
- role identity and separation;
- evidence paths, content digests, probes, comparators, and runner receipts;
- output manifest integrity;
- event-chain integrity;
- finding and reverification rules;
- unresolved or invalid challenges;
- nonce consumption and replay status.

It then emits `BLOCKED`, `NEEDS_HUMAN`, or
`READY_FOR_HUMAN_APPROVAL`.

## Threats addressed

- stale evidence reused for changed candidate bytes;
- agents approving their own acceptance contract;
- a narrative `PASS` overriding failed measurements;
- missing fresh-user evidence;
- forged or borrowed evidence from another role or run;
- post-capture evidence tampering;
- replay of a consumed run authorization;
- unresolved findings marked fixed without current reverification;
- process crashes, oversized output, or timeouts misreported as success.

## Non-goals

- automatically deciding whether an external action is authorized;
- replacing legal, compliance, security, or domain experts;
- proving evidence-producer independence without operational isolation;
- preventing compromise of the host or signing authority;
- providing a hosted UI, provider integration, or production deployment.
