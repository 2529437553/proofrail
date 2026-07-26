# Open-source scope

This repository is a deliberately minimal extraction of the provider-neutral
ProofRail core.

## Included

- deterministic evidence-gate library;
- typed records and JSON Schemas;
- sealed candidate snapshots and digests;
- single-use run registry;
- runner and role attestations;
- provider-neutral subprocess adapter;
- blinding and deterministic benchmark utilities;
- focused offline unit tests;
- public architecture and contribution documentation.

## Intentionally excluded

- private benchmark oracle, truth, mapping, and replay material;
- historical run logs, receipts, acceptance records, and coordination files;
- GOAI submission artifacts and personal contact or shipping information;
- credentials, Keychain references, provider endpoints, and customer data;
- local build caches and machine-specific paths;
- AgentTeams deployment configuration, runtime bridges, copied upstream
  artifacts, patches, images, and controller binaries;
- paid-provider smoke tests and production deployment claims.

The excluded AgentTeams work mixes vendor-derived material, local deployment
evidence, and environment-specific policy. It should be published, if at all,
only as a separately licensed and independently sanitized integration.
