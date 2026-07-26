# Contributing

ProofRail is an experimental fail-closed evidence gate. Contributions should
preserve deterministic behavior, exact candidate binding, role separation, and
explicit human authorization boundaries.

## Development setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Contribution expectations

- Add or update tests for every behavioral change.
- Treat ambiguous, stale, malformed, or unverifiable evidence as a failure to
  prove readiness.
- Never turn a model or agent-authored `PASS` label into trusted coverage.
- Keep provider calls, network access, credentials, and external mutations out
  of the default test suite.
- Do not commit private benchmark truth, signing keys, access tokens, customer
  data, internal run logs, or machine-specific paths.
- Record important compatibility or security tradeoffs in the pull request.

Changes to schemas or signed payloads must explain compatibility impact and
include tamper-detection regression tests.
