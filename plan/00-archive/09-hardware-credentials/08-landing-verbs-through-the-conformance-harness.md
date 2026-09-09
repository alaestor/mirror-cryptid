---
tags:
  - type/plan/task
  - scope/core
  - scope/pgp
  - scope/age
  - scope/ssh
status: done
blocked-by:
  - "[[plan/00-archive/09-hardware-credentials/03-pgp-on-the-openpgp-applet]]"
  - "[[plan/00-archive/09-hardware-credentials/04-age-on-the-piv-applet]]"
  - "[[plan/00-archive/09-hardware-credentials/05-ssh-on-the-fido2-applet]]"
---

Run each plugin's *landing* verbs through the harness from
[[plan/00-archive/06-ssh-and-the-plugin-contract/10-the-conformance-harness]], not just its credential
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
kinds (`card-present`, a PIN, a touch) that only [[plan/00-archive/07-hardware-simulation]]'s doubles
can satisfy -- and `ssh`'s FIDO2 applet has none
([ADR-0052](../../docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary.md)).
Concretely, expect:

- `pgp` and `age` landing fixtures can run at the `simulated` tier the applet responders
  already provide ([[plan/00-archive/07-hardware-simulation/05-the-applet-responder]],
  [[plan/00-archive/07-hardware-simulation/06-the-virtual-reader]]), so most of their landing verbs
  should come back `conformant`, not `skipped`.
- `ssh`'s landing fixture has no `simulated` tier to run against at all -- every verb whose
  ceiling exceeds `vault-unlocked` is expected to report `skipped`, which is not a failure
  (`plan/06/10`'s own rule). What the fixture still buys for `ssh` is `describe`'s
  `contract` check and whatever of `plan`/`probe` stays inside `vault-unlocked` (a
  vault-shut `probe` reporting `exists: null` is exactly the fixture-state case
  `plan/06/10` already asserts generically, and is worth confirming a landing target hits
  the same path).

# Tasks
- [x] Confirm `target.kind: "landings"` round-trips through `conformance.py` correctly --
      target resolution, tier selection, and the two shut-vault rules all read the
      landing's own `describe` ceiling, not the credential type's
- [x] `tests/conformance/pgp-landing.json`, `age-landing.json`, `ssh-landing.json` (or
      equivalent naming `checks.conformance` composes in) -- one `landings`-kind fixture per
      plugin, alongside the existing credential-kind ones, not replacing them
- [x] `ssh-landing.json` specifically: confirm the all-`skipped` outcome is the honest
      answer, not a fixture built wrong -- cross-check against `describe`'s `requires`
      ceiling for each landing verb before assuming a verb should have run
- [x] `docs/plugins.md`'s conformance section: note that a `landings`-kind fixture is a
      separate concern from a `credentials`-kind one and both are expected per plugin,
      alongside the mention `plan/06/10` and `checks.conformance` should keep in sync

# Notes

`checks.conformance` stays fake-tier only, gating (`modules/core/checks.nix`). A new
opt-in, non-gating `simulated`-tier composition also landed as part of this task:
`cryptid conformance --tier TIER` / `CRYPTID_CONFORMANCE_TIERS` (env var, CLI flag adds to
it) in `src/cryptid/conformance.py`, and `nix run .#conformance-simulated -- FIXTURE.json`
(`modules/core/hardware-double.nix`) which wraps it with the hardware-double harness.

Running the new `pgp-landing.json`/`age-landing.json` fixtures for real against the double
via `conformance-simulated` surfaced three live-fire bugs, all **out of this task's own
scope** (they belong to already-"done" tasks 03/04) but fixed anyway, each its own commit,
once diagnosed, since they were small and pinned down precisely:

- `plugin_pgp/landing.py`'s `touch_command()` built an `oct admin ... touch ...` argv with
  no `--admin-pin` and never delivered one via `tool.run_fd_paths` -- real `oct admin touch`
  needs the Admin PIN and failed without a controlling TTY to fall back to prompting.
  **Fixed** (`4c07c55`).
- `plugin_age/landing.py`'s `landing_plan`'s "generate" shape unconditionally set
  `"destructive": True` on its action, even though `_decide` only reaches that shape when
  `observed is None` (the slot is empty -- nothing to destroy). This made `plan` violate
  ADR-0062 whenever it was asked with the vault shut. `plugin_pgp/landing.py`'s equivalent
  "generate" action deliberately carries no `destructive` key for the same empty-slot
  reason. **Fixed** (`25d6473`), `plugin_age` now matches.
- `plugin_age/landing.py`'s `landing_apply` never wrote `recipient.txt` into a landing's
  public generation (only `landing.json`, this plugin's own bookkeeping) -- `verbs.export`
  and `group.py`'s membership read both actually look for `recipient.txt`, so every age
  landing that had ever been minted or adopted was permanently unexportable. **Fixed**
  (`8ba0930`).
  (Separately, `age-landing.json`'s fixture asked for `touchPolicy: "cached"`, which the
  double's PIV responder rejects as requiring YubiKey ≥4.3; the fixture now uses `"always"`
  instead, which is a fixture fix, not a plugin one, and is in scope here.)

With all three fixed, `age-landing.json` reaches fully **conformant, 9/9, zero skips**
against `conformance-simulated`. `pgp-landing.json` still reports two NONCONFORMANT
(`apply`, and `export` as its downstream consequence) that are **not** plugin bugs:
`hardware-double/responder/openpgp.py` implements no User Interaction Flag / touch-policy
machinery at all, so `oct admin ... touch --key SIG --policy Off` correctly fails with
`UnsupportedFeature`. That is a feature gap in the OpenPGP applet responder itself
([[plan/00-archive/07-hardware-simulation]]'s domain) -- a real addition (UIF state, `PUT DATA`/
`admin touch` semantics), not a small defect, and left unbuilt here as out of scope.
