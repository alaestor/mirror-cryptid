---
tags:
  - type/plan/task
  - scope/schema
  - scope/core
status: done
---

[ADR-0033](../../docs/adr/0033-rotation-cadence-is-a-flat-cryptid-scope-field.md) is explicit:
`rotationCadence` is mandatory on every credential, purely diagnostic, and "`verify` reports
on it and stops there." Nothing does. `src/cryptid/verify.py`'s closed `NAMES` registry
(built in [[plan/00-archive/09-hardware-credentials/12-the-settings-block-and-named-diagnostics]]) has
no core-scope rotation finding at all — only `pgp-expiry-imminent`, which is `pgp`'s own
plugin-scope concern over its `config.expiry` field, a different thing by design
(ADR-0033's own opening paragraph is the reason the two were kept apart: a cadence prefix
that named a PGP-native operation was the original defect).

Found chasing [[plan/14-v0-1-0-acceptance/01-the-protocol-fixture-graduates]]:
`tests/schema/milestone/protocol-v0.1.0.nix` names `settings.diagnostics.rotation-overdue`
in its `settings` block and every credential carries a `rotationCadence`, on the assumption
this diagnostic exists. It doesn't, and evaluation refuses the fixture for naming an unknown
diagnostic. This is the real gap ADR-0033 promised closing, not a fixture typo — the fixture
was written to the ADR's promise, not to the tree.

# Tasks
- [x] Pick the name (`rotation-overdue` reads right and matches the fixture's existing
      guess, but confirm it doesn't collide with anything reserved) and add it to the closed
      registry in both places that must stay in sync by hand: `src/cryptid/verify.py`'s
      `NAMES` and `modules/lib/_schema/schema.nix`'s `diagnosticNames`
      ([[plan/00-archive/09-hardware-credentials/12-the-settings-block-and-named-diagnostics]] built
      that mirroring convention; follow it rather than reinventing).
- [x] Decide what "overdue" reads against. `rotationCadence` is a bare duration
      (`"13mo"`, `"never"` meaning never) with no start date in the schema — the natural
      anchor is the credential's current generation, whose `created` timestamp
      `src/cryptid/generations.py`'s `Metadata` already records. `"never"` never fires.
      No duration parser exists anywhere in `src/cryptid` yet (checked); this task adds the
      first one, scoped to `rotationCadence`'s own grammar (`N[ymwd]`, per
      `sq key subkey bind --expiration`'s duration syntax `docs/schema.md` already models
      the field on).
- [x] Wire the check into `verify.py`'s `check()` for every credential target, alongside the
      existing core checks (`declared_exists`, `stale_landing`, …) — this is core-scope, not
      a plugin's `probe` opinion, per ADR-0033's own "cadence's consumer is core."
- [x] Fixture coverage: a credential past its cadence reports the finding at whatever level
      `settings.diagnostics` assigns (WARNING by default framing, PROBLEM if promoted,
      per ADR-0036/ADR-0073's existing override machinery — no new mechanism needed, only
      the finding itself); `"never"` never reports; a credential within cadence is `OK` or
      silent, matching how the other diagnostics in this registry behave.
- [x] Once the diagnostic exists, walk `tests/schema/milestone/protocol-v0.1.0.nix` for any
      remaining evaluation failures — the co-residency refusal
      [ADR-0075](../../docs/adr/0075-certifiedby-is-a-co-residency-claim.md) was just
      corrected to narrow to sign-capable subkeys only, but the code in
      `modules/plugins/_schema/pgp.nix`'s `generateOnCardCollisions` still implements the
      *old*, wider refusal (it was not updated — the ADR amendment is documentation-only so
      far) and needs to gate on `credentials.${name}.purpose == "signing"` to match. Without
      that, `alice/card-encrypt` (purpose `encryption`, `generate-on-card`, `certifiedBy =
      "alice/primary"`, an offline primary) still refuses at evaluation despite the ADR now
      permitting it. `alice/card-sign` (purpose `signing`) stays refused either way — per the
      corrected ADR, an operator who wants a resident signing subkey certified by an offline
      primary is still asking for what `sq` cannot build. **That fixture entry needs an
      operator decision, not a mechanical fix**: switch `alice/card-sign`'s landing to
      `copy-to-card` under the vault-resident primary (recoverable, but the subkey now has a
      vault copy — `exposure` stays `hardware` either way per ADR-0070, the tradeoff is
      recoverability, not classification), or land `alice/primary` itself with
      `generate-on-card` on the same device (which contradicts the fixture's own "eternal
      offline primary" framing and is very unlikely to be what's wanted). Surface this choice
      rather than picking `copy-to-card` silently — it changes what the milestone's real
      protocol actually does, not just whether a fixture evaluates.
- [x] Once `alice/card-sign`'s landing is settled and `rotation-overdue`/whatever name it
      gets exists, re-run evaluation, fix anything else that surfaces, and hand back to
      [[plan/14-v0-1-0-acceptance/01-the-protocol-fixture-graduates]] to finish moving the
      fixture into `tests/schema/valid/` with its milestone commentary trimmed.

# Non-goals

Not touching `pgp-expiry-imminent` or any plugin-scope diagnostic — those already exist and
already work; this is only the core-scope gap ADR-0033 left open. Not re-litigating whether
`generate-on-card` should be allowed for sign subkeys under an offline primary — ADR-0075's
correction already settled that it stays refused, for the tooling reason given there.
