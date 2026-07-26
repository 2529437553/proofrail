# Security policy

ProofRail is an experimental alpha release. Do not treat it as a complete
security boundary or deploy it unchanged in a high-risk production system.

## Supported versions

Only the latest release on the default branch is supported during the alpha
stage.

## Reporting a vulnerability

Please avoid filing a public issue for a suspected vulnerability. Use GitHub's
private security-advisory channel for this repository when available, or
contact the repository owner privately through their GitHub profile.

Include the affected version or commit, reproduction steps, expected behavior,
actual behavior, and the security impact. Do not include live credentials,
customer data, or third-party secrets.

## Trust-boundary notes

- HMAC receipts provide integrity only when keys are generated, stored, and
  used by genuinely separated authorities.
- Prompt instructions are not access control.
- A content digest proves byte identity, not semantic correctness.
- A deterministic gate can validate only the contract and evidence it is
  given; incomplete criteria can still produce an incomplete safety claim.
- `READY_FOR_HUMAN_APPROVAL` never authorizes an external action.
