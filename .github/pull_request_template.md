## What changed

Describe the smallest coherent change and the user/developer impact.

## Why

State the failure, missing capability, or evidence gap this addresses.

## Trust and compatibility

- [ ] Signed payload or schema compatibility is unchanged, or the impact is explained.
- [ ] Human authorization boundaries remain explicit.
- [ ] No private benchmark, credential, customer data, runtime receipt, or local path is included.
- [ ] Provider/network/external-mutation behavior is unchanged, or the change is explicitly documented.

## Verification

- [ ] Tests were added or updated.
- [ ] `python -m unittest discover -s tests -v` passes.
- [ ] `python examples/five_minute_gate.py` passes.
- [ ] Failure recovery and recipient impact were checked.

List the exact commands and any remaining uncertainty.
