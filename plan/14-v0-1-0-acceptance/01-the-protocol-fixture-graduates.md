---
tags:
  - type/plan/task
  - scope/schema
status: done
---

`tests/schema/milestone/protocol-v0.1.0.nix` moves to `tests/schema/valid/`, unchanged, and
the corpus accepts it.

The fixture is the operator's protocol written in the schema's own language: an eternal
offline PGP certification primary; resident sign and encrypt subkeys with expiry, landed on
the token; a further signing subkey delivered to a host under age encryption; two age keys
and two ssh keys, each resident plus offline recovery; and the tested `recipients.txt` and
`authorized_keys` those pairs materialize into.

It does not evaluate today, and that is its job -- every failure is a named gap in
expressiveness. `tests/schema/default.nix` scans only `valid/` and `refused/`, so it gates
nothing until it graduates.

Known gaps at filing, each owned elsewhere:
- `settings.diagnostics.<name>` -- [[plan/09-hardware-credentials/12-the-settings-block-and-named-diagnostics]]
- `hardware` primaries and vault-resident subkeys -- [[plan/09-hardware-credentials/10-pgp-hardware-exposure-and-vault-subkeys]]
- a dispatchable `outputs` and the `age-encrypt` mechanism -- [[plan/09-hardware-credentials/11-outputs-become-dispatchable]], [[plan/12-sealing-host-material]]

All three were closed before this task's first real evaluation pass, and the fixture still
does not evaluate. Two live failures surfaced, neither a leftover from the list above:

- `settings.diagnostics.rotation-overdue` names a diagnostic that does not exist.
  `rotationCadence` (ADR-0033) is mandatory on every credential and its own ADR promises
  "`verify` reports on it and stops there," but no core-scope rotation finding was ever
  built -- filed as [[plan/09-hardware-credentials/13-rotation-cadence-gets-a-diagnostic]].
- `alice/card-sign` and `alice/card-encrypt` both named `certifiedBy = "alice/primary"`
  (vault-resident, offline) while `generate-on-card`, which
  [ADR-0075](../../docs/adr/0075-certifiedby-is-a-co-residency-claim.md) refused outright
  for every purpose. That refusal was too wide -- corrected in place to scope it to
  sign-capable subkeys only, since encrypt/authenticate subkeys need no embedded backsig and
  bind cleanly under an offline primary with no tooling gap at all. The schema code
  (`modules/plugins/_schema/pgp.nix`) has not been updated to match the corrected ADR yet,
  and `alice/card-sign` (purpose `signing`) needs an operator decision on how to land it
  since the corrected ADR still refuses that one. Both folded into
  [[plan/09-hardware-credentials/13-rotation-cadence-gets-a-diagnostic]] rather than a
  second task, since both block the same fixture and the rotation diagnostic has to land
  first to see whether anything else is hiding behind it.

[[plan/09-hardware-credentials/13-rotation-cadence-gets-a-diagnostic]] is done: the
`rotation-overdue` diagnostic exists (`src/cryptid/verify.py`, `modules/lib/_schema/schema.nix`),
`generateOnCardCollisions` in `modules/plugins/_schema/pgp.nix` now gates on `purpose ==
"signing"` to match the corrected ADR-0075, and `alice/card-sign` lands via `copy-to-card`
(the operator's choice, made explicit rather than picked silently -- `sq` still cannot author
the embedded backsig a resident signing subkey needs from an offline primary it never shared
a place with; see the ADR's "Considered and Rejected" entry on cryptid speaking
PSO:COMPUTE DIGITAL SIGNATURE itself, which stays out of scope). Re-running `evalSchema`
against `tests/schema/milestone/protocol-v0.1.0.nix` now succeeds with no refusals.

# Tasks
- [x] Move the fixture into `tests/schema/valid/` now that it evaluates, with its milestone
      commentary (the "Known gaps" preamble, all now closed) trimmed to what a fixture
      belongs to carry.

## Note, added later: `nix run .#schema-simulated` surfaced two more, now fixed

`schema-simulated` (`modules/core/hardware-double.nix`) actually dispatches `plan` for
every name a schema declares, against the double -- one step past `evalSchema`'s pure
evaluation. Running it against this fixture surfaced two real bugs, neither present in the
list above because `evalSchema` alone can't reach them:

- `plugin_ssh.scope.check_scope` and `plugin_age.scope.check_scope` both unconditionally
  refused any `hardware`-exposure lone `credentials` target, even though both plugins'
  `landing.py` already fully implement minting one (`ssh-keygen -sk` resident credentials,
  `age-plugin-yubikey` identities respectively). Fixed to defer to the landing instead,
  mirroring `plugin_pgp.verbs._plan_primary`/`_apply_primary`'s existing pattern.
- `alice/card-sign` and `alice/card-encrypt` both declared `exposure = "hardware"` on the
  credential while landing via `copy-to-card`, which stages a *vault-resident* secret onto
  the card (`plugin_pgp/landing.py`'s own `check_landing_scope` contract) -- contradicting
  their own exposure. Corrected both to `exposure = "offline"`, matching the pattern
  `tests/test_plugin_pgp.py`'s own `alice/card-auth`/`alice/card-decrypt` fixtures already
  used for the same recipe.

With both fixed, `schema-simulated` gets past every target's scope/landing checks. One
remaining refusal is not a fixture bug: `alice/card-encrypt`'s `copy-to-card` plan reads the
vault to compare the card's slot against the credential's own vault-resident secret
(`plugin_pgp/landing.py`'s `_decide`, shared by `plan` and `apply`), so it needs the vault
open -- but `schema-simulated` deliberately never opens one (`packages.schema-simulated`'s
own comment: "`plan` only: non-mutating, so it needs no vault"). `devices-provisioned.nix`
hits the identical class of refusal (`cryptid-plugin-yubikey`: "the vault is shut, so what
is already provisioned cannot be read"), for the same underlying reason: a `deviceSecrets`
plan also has to read existing vault state to tell a rotation from a reset. This is a
structural scope limit of `schema-simulated` as designed, not a defect in either fixture --
recorded here rather than reopening this task's `status`.
