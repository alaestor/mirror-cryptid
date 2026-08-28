---
tags:
  - type/plan/task
  - scope/core
  - scope/pgp
  - scope/age
  - scope/ssh
status: todo
blocked-by:
  - "[[plan/09-hardware-credentials/03-pgp-on-the-openpgp-applet]]"
  - "[[plan/09-hardware-credentials/04-age-on-the-piv-applet]]"
  - "[[plan/09-hardware-credentials/05-ssh-on-the-fido2-applet]]"
---

Run each plugin's *landing* verbs through the harness from
[[plan/06-ssh-and-the-plugin-contract/10-the-conformance-harness]], not just its credential
verbs.

Kept as its own task rather than a checklist item repeated identically in each of `03`,
`04`, and `05`, for the same reason `06` pulled `recover` out on its own: it is one
concern, decided once, that would otherwise drift three ways if each plugin task answered
it independently. `tests/conformance/{pgp,age,ssh}.json` already exist and already pass --
`checks.conformance` is green today -- but every one of them names a `credentials`-kind
target only. `landings.<credential>.<device>` is core's own entity
([ADR-0064](../../docs/adr/0064-a-landing-is-a-first-class-artifact.md)), addressable and
verb-targeted independently of the credential it lands, and the harness's own wire format
already carries a `target.kind` field for exactly this (`src/cryptid/conformance.py`) --
nothing has ever pointed it at `"landings"`. Each plugin task's checklist named this
generically ("through the conformance harness") without noticing the fixture it already
shipped does not reach the landing half of the plugin at all; this task is where that gets
noticed once and fixed for all three rather than silently re-approved three times.

What a landing fixture can actually assert differs from the credential one, because most
landing verbs' `describe` ceiling reaches past `vault-unlocked` into device requirement
kinds (`card-present`, a PIN, a touch) that only [[plan/07-hardware-simulation]]'s doubles
can satisfy -- and `ssh`'s FIDO2 applet has none
([ADR-0052](../../docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary.md)).
Concretely, expect:

- `pgp` and `age` landing fixtures can run at the `simulated` tier the applet responders
  already provide ([[plan/07-hardware-simulation/05-the-applet-responder]],
  [[plan/07-hardware-simulation/06-the-virtual-reader]]), so most of their landing verbs
  should come back `conformant`, not `skipped`.
- `ssh`'s landing fixture has no `simulated` tier to run against at all -- every verb whose
  ceiling exceeds `vault-unlocked` is expected to report `skipped`, which is not a failure
  (`plan/06/10`'s own rule). What the fixture still buys for `ssh` is `describe`'s
  `contract` check and whatever of `plan`/`probe` stays inside `vault-unlocked` (a
  vault-shut `probe` reporting `exists: null` is exactly the fixture-state case
  `plan/06/10` already asserts generically, and is worth confirming a landing target hits
  the same path).

# Tasks
- [ ] Confirm `target.kind: "landings"` round-trips through `conformance.py` correctly --
      target resolution, tier selection, and the two shut-vault rules all read the
      landing's own `describe` ceiling, not the credential type's
- [ ] `tests/conformance/pgp-landing.json`, `age-landing.json`, `ssh-landing.json` (or
      equivalent naming `checks.conformance` composes in) -- one `landings`-kind fixture per
      plugin, alongside the existing credential-kind ones, not replacing them
- [ ] `ssh-landing.json` specifically: confirm the all-`skipped` outcome is the honest
      answer, not a fixture built wrong -- cross-check against `describe`'s `requires`
      ceiling for each landing verb before assuming a verb should have run
- [ ] `docs/plugins.md`'s conformance section: note that a `landings`-kind fixture is a
      separate concern from a `credentials`-kind one and both are expected per plugin,
      alongside the mention `plan/06/10` and `checks.conformance` should keep in sync
