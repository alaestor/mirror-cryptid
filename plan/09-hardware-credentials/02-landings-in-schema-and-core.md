---
tags:
  - type/plan/task
  - scope/core
  - scope/schema
status: doing
blocked-by:
  - "[[plan/09-hardware-credentials/01-grilling-landing-credentials-on-a-token]]"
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
> Unblocks a deferred item in [[plan/07-hardware-simulation/06-the-virtual-reader]] only
> indirectly: the PIV path that item waits on is
> [[plan/09-hardware-credentials/04-age-on-the-piv-applet]]. Check it off there.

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
- [ ] `card-present: <device>` as a serial assertion in core's precheck -- **unblocked**:
      [ADR-0069](../../docs/adr/0069-presence-is-a-targetless-device-verb-answering-a-tri-state.md)
      settled the mechanism. A **targetless** device-plugin verb, asked the way `describe`
      is, handed a serial and answering the tri-state `present` / `absent` /
      `unable-to-look`; resolved in `session.py`'s budget beside `pin:`, one question per
      distinct device (`ordering.key` already knows every target's `(device, applet)`), so a
      wrong token refuses the invocation before anything moves. Read-only verbs carve out:
      `probe`/`verify` answer `exists: null` with a finding rather than failing. The OpenPGP
      path is `resolve_identifier`'s existing `oct info` lookup; the PIV path needs
      [[plan/07-hardware-simulation/07-the-reader-wears-a-yubikey-atr]] before it can be
      tested against the double at all (`ykman list --serials` prints nothing there, and is
      the wrong primitive regardless -- see `09`'s Outcome)
- [x] Invocation ordering by (device, applet): `ordering.by_applet` (new module) is a
      stable partition of a resolved target list, wired into `run_plan`/`run_apply`/
      `run_proof` right after the cascade/proof-walk that produces the list it orders.
      The cached-PIN fallback for a target that genuinely spans applets is *not* separate
      new work -- `session.py`'s Session-wide secrets dict already resolves every PIN once
      for the whole invocation regardless of order (see its own docstring), so the
      "fallback" is that existing mechanism, not something this item still owes. What
      remains is confirming a real device-side cache (`age-plugin-yubikey --pin-policy
      once`) actually behaves this way once one exists --
      [[plan/09-hardware-credentials/04-age-on-the-piv-applet]]'s own checklist item.
- [ ] Reset annotation enumerates landings on the applet, slot-scoped where the applet has
      slots -- `endangered.by` now walks `landings` (was `credentials.<name>.device`) and
      names the right credentials; it does not yet carry `landing.config.slot` into the
      annotation, since no real plugin publishes `slot` yet to make that meaningful
- [x] A read-only verb never prompts: `probe` answers `exists: null` where it would have to
      ask for a PIN, rather than asking (ADR-0068); `declared_exists` no longer blames the
      vault for a landing's `exists: null`
