---
tags:
  - type/plan/task
  - scope/yubikey
  - scope/nix
status: todo
blocked-by:
  - "[[plan/07-hardware-simulation/03-the-applet-rig]]"
---

Tier two of [[docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary|ADR-0052]],
by its fallback route: 03's timebox expired on a licensing wall (Oracle's Java Card
Development Kit, not fetchable from a sandboxed build and not vendorable into this
repository), not a fragile build. This task is what that amendment commits to instead -- a
bespoke double for the OpenPGP and PIV applets, speaking only the APDU subset `oct` and
`ykman` actually send, real enough to be driven by the real pinned tools over a real PC/SC
virtual reader.

The claim this tier exists to prove is about the *token's* state machine: that an APDU
sequence actually leaves the applet holding a subkey, that a retry counter decrements on a
bad PIN, that a reset destroys keys. A double we wrote proves our tools behave against a
model of that state machine, not that a real applet's does -- ADR-0052's own stated cost of
this route, restated here so it is not rediscovered as a surprise partway through.

> [!NOTE]
> The double imports nothing from cryptid and speaks none of cryptid's vocabulary --
> tokens, applets, APDUs, and nothing else. Its own top-level directory, its own package
> and flake-parts module, consumed like any other flake output, so extracting it later is a
> folder deletion and a few lines of `flake.nix`. See
> [[plan/07-hardware-simulation/README]]. This constraint outlives the pivot from 03 --
> it was never about jCardSim or Oracle's kit, it is about what this repository is allowed
> to know about.

## What to model, and what not to

Scope this to the APDUs `oct pin`/`system factory-reset` and `ykman piv reset`/
`access change-pin`/`change-puk`/`change-management-key` actually send against a real
card -- verify the exact command/response bytes against the OpenPGP card 3.4 specification
and NIST SP 800-73 (PIV) rather than against either tool's source, since the double's job
is to look like a *card*, and a tool bug it happened to compensate for is not a card
behaviour to preserve. Retry counters need real decrement-then-block semantics, since that
is one of the two claims tier one cannot make on its own. Touch policy can be *stored*, per
ADR-0052, never enforced.

# Tasks
- [ ] Verify the exact APDU shapes against the OpenPGP card and PIV specifications, not
      against `oct`/`ykman` source -- the double stands in for a card, not for a tool's
      assumptions about one
- [ ] Build the double: an APDU responder for the OpenPGP command subset (PIN change,
      admin PIN change, factory reset, retry-counter decrement and block) and the PIV
      subset (PIN/PUK/management-key change, reset)
- [ ] Wire it to `vsmartcard-vpcd` so the real pinned `oct`/`ykman` drive it unmodified over
      a real PC/SC virtual reader
- [ ] Expose as an opt-in flake output and a dev-shell entry, explicitly non-gating, with
      its absence in CI recorded rather than silently tolerated (same posture ADR-0052
      already set for tier two)
- [ ] Tests for the claims tier one cannot make: an APDU sequence leaves the applet holding
      a subkey, a retry counter decrements and then blocks, a reset destroys key material
- [ ] Keep the double free of cryptid's vocabulary and imports
- [ ] PIV applet driven by `age-plugin-yubikey` -- blocked: needs the age hardware path
      ([[plan/09-hardware-credentials]]). Revisit once that lands.
- [ ] Update `docs/tooling.md`'s uncoverable list and `docs/adr/0052-*` if building this
      surfaces a claim that turns out not to be provable even by a bespoke double
