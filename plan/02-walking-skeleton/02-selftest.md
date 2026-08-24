---
tags:
  - type/plan/task
  - scope/core
status: todo
spec: []
blocked-by:
  - "[[plan/02-walking-skeleton/01-flake-and-devshell]]"
---

`cryptid selftest` exercises the *pinned tool surface*, never a real credential: generate
a throwaway key, sign, encrypt, decrypt, verify, parse the JSON output, all against
synthetic material discarded immediately after. Distinct from `verify` (does a real
artifact match what's declared) and `proof` (does a real credential work). See
[tooling.md](../../docs/tooling.md#pinning-and-self-test) and
[ADR-0018](../../docs/adr/0018-selftest-gates-generative-apply-and-is-a-flake-check.md).

Built before the PGP plugin deliberately, because
[ADR-0018](../../docs/adr/0018-selftest-gates-generative-apply-and-is-a-flake-check.md)
puts a passing self-test in the failure path of every generative `apply` — so it has to
exist before there is an `apply` to gate. `08-pgp-primary` wires the gate itself.

Each check reports **pass, fail, or unreachable**, reusing `verify`'s vocabulary, and
overall failure is driven only by an actual `fail`. There is no CI mode and no hardware
mode: one set of checks runs everywhere and the environment decides what's reachable. In
this segment every hardware check reports `unreachable` by construction — that is the
correct result, not a stub.

`sq` and `oct` move quickly. Verify their flag surface, and especially their passphrase
handling, against the pinned version rather than against documentation or a secondhand
summary. That distrust is the entire reason this command exists.

# Tasks
- [ ] `sq`/`sqop` round-trip checks: generate, sign, verify, encrypt, decrypt
- [ ] Tool output parsing checks — the JSON shapes core will actually depend on
- [ ] Three-way pass/fail/unreachable reporting, failure driven only by `fail`
- [ ] Hardware checks present and reporting `unreachable` with no token attached
- [ ] Expose as a Nix flake check so `nix flake check` is the pin-review integration point
