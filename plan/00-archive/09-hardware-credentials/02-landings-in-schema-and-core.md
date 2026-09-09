---
tags:
  - type/plan/task
  - scope/core
  - scope/schema
status: done
blocked-by:
  - "[[plan/00-archive/09-hardware-credentials/01-grilling-landing-credentials-on-a-token]]"
---

Build the `landings` entity and everything about it that is core's. This lands before any
plugin needs it, because all three plugins in this segment fill the same block and none of
them can be written against a shape that does not exist yet.

The design is settled -- ADR-0064 through ADR-0068 -- so this task implements rather than
decides. `docs/schema.md#landing` is the reference for the option shapes.

> [!CAUTION]
> Two of the refusals here are the kind that must be *unrepresentable* rather than checked
> at run time. `generate-on-card` on a second landing of one credential mints a second key
> wearing the first's name; a `recipe` the credential's plugin does not publish is the same
> class of error a group's unpublished recipe already is. Both belong at evaluation.

> [!NOTE]
> Unblocks a deferred item in [[plan/00-archive/07-hardware-simulation/06-the-virtual-reader]] only
> indirectly: the PIV path that item waits on is
> [[plan/00-archive/09-hardware-credentials/04-age-on-the-piv-applet]]. Check it off there.

# Tasks
- [x] `landings.<credential>.<device>` in the schema module: `recipe` and a plugin-owned
      `config`, keyed by the pair so uniqueness is structural
- [x] Remove `credentials.<name>.device`; move `recovery` to `meta.recovery` with nothing
      reading it but `explain` and `recover`
- [x] Remove the `hardware` => `public` default on `class`; let each artifact carry the
      class its producing plugin declares
- [x] Remove `provision.<applet>.touchPolicy` from the device module
- [x] Evaluation-time refusals: at most one `generate-on-card` landing per credential, with
      the remedy named in the message; a `recipe` the credential's plugin does not publish
- [x] Path derivation: `<class>/<type>/<credential>/<device>/<timestamp>@<N>/`, public half
      and stub on their respective sides
- [x] Verb dispatch on a landing as a target, through the credential's `type`
- [x] Stale-landing detection in `verify`: a landing behind the credential's current
      generation is a PROBLEM, never drift that self-heals
- [x] `card-present: <device>` as a serial assertion in core's precheck --
      [ADR-0069](../../docs/adr/0069-presence-is-a-targetless-device-verb-answering-a-tri-state.md)'s
      mechanism, implemented: `plugins.present` calls the device plugin's own new
      **targetless** `card-present` verb (asked the way `describe` is, outside
      `plugins.VERBS` so the conformance harness -- which walks per-target verbs -- leaves
      it alone), handed a serial and answering the tri-state `present` / `absent` /
      `unable-to-look`. `session.Session.confirm_present` resolves every `card-present:`
      requirement in the budget before the vault is even opened -- cheapest and touchless
      first -- and refuses by name on anything but `present`. Read-only verbs carve out
      structurally: `probe`/`verify` never build a `Session`/`Budget` at all, so this
      precheck is never in their path. `plugin_yubikey.verbs.card_present` checks each of
      the device's declared applets through that family's own reader-scoped primitive --
      OpenPGP via `resolve_identifier`'s existing `oct info` lookup, PIV via `ykman list
      --serials` (the wrong primitive per ADR-0069's own Outcome, but the only one
      available before [[plan/00-archive/07-hardware-simulation/07-the-reader-wears-a-yubikey-atr]]
      lands -- unit-tested with a mocked `ykman`, but its double-backed behaviour is not
      yet exercisable until that item lands, per that item's own note)
- [x] Invocation ordering by (device, applet): `ordering.by_applet` (new module) is a
      stable partition of a resolved target list, wired into `run_plan`/`run_apply`/
      `run_proof` right after the cascade/proof-walk that produces the list it orders.
      The cached-PIN fallback for a target that genuinely spans applets is *not* separate
      new work -- `session.py`'s Session-wide secrets dict already resolves every PIN once
      for the whole invocation regardless of order (see its own docstring), so the
      "fallback" is that existing mechanism, not something this item still owes. What
      remains is confirming a real device-side cache (`age-plugin-yubikey --pin-policy
      once`) actually behaves this way once one exists --
      [[plan/00-archive/09-hardware-credentials/04-age-on-the-piv-applet]]'s own checklist item.
- [x] Reset annotation enumerates landings on the applet, slot-scoped where the applet has
      slots -- `endangered.by` now walks `landings` (was `credentials.<name>.device`) and
      names the right credentials, and carries `landing.config.slot` into the annotation
      where the landing declares one (`age`'s PIV landings, `docs/schema.md`'s
      `config.slot`) -- `pgp`'s landings still declare none, by design, and are named
      plainly as before
- [x] A read-only verb never prompts: `probe` answers `exists: null` where it would have to
      ask for a PIN, rather than asking (ADR-0068); `declared_exists` no longer blames the
      vault for a landing's `exists: null`
