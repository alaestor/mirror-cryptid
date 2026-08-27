---
tags:
  - type/plan/task
  - scope/yubikey
  - scope/nix
status: todo
blocked-by:
  - "[[plan/07-hardware-simulation/01-grilling-hardware-test-doubles]]"
---

Tier two of [[docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary|ADR-0052]]:
a real open applet in a Java Card runtime, exposed through `vsmartcard`'s virtual reader so
the real pinned tools drive it unmodified. It proves claims about the *token's* state
machine, which is why it runs somebody else's applet rather than ours.

**This task is timeboxed.** `vsmartcard-vpcd` is in nixpkgs; jCardSim, PivApplet, NeoPGP,
and SmartPGP are not, and packaging a Maven build reproducibly is the known-unpleasant
part. If it needs many patches or proves fragile, stop and take the fallback: a bespoke
applet-level double answering only the APDUs our tools actually send, with its lower
fidelity stated rather than discovered. Either outcome closes this task; only silence about
which one happened would be a failure.

Two facts to settle while building, both of which move work between tiers if they come out
badly: whether `oct admin touch` ("if supported") works against the open OpenPGP applets,
and that retry counters have no `oct` path at all and therefore stay with the `ykman`
stand-in.

> [!NOTE]
> The rig imports nothing from cryptid and speaks none of cryptid's vocabulary -- tokens,
> applets, APDUs, CTAP, and nothing else. Its own top-level directory, its own package and
> flake-parts module, consumed like any other flake output, so extracting it later is a
> folder deletion and a few lines of `flake.nix`. See [[plan/07-hardware-simulation/README]].

# Tasks
- [ ] Package a Java Card runtime and at least one OpenPGP applet, behind `vpcd`
- [ ] Drive it with the real `oct`: PIN change, touch policy, keygen, factory reset
- [ ] Expose as an opt-in flake output and a dev-shell entry, explicitly non-gating, with
      its absence in CI recorded rather than silently tolerated
- [ ] Keep the rig free of cryptid's vocabulary and imports
- [ ] Package a PIV applet and drive it with `age-plugin-yubikey` -- blocked: needs the age
      hardware path ([[plan/09-hardware-credentials]]). Revisit once that lands.
- [ ] If the timebox expires: build the bespoke applet-level double instead, and amend
      ADR-0052 with which route was taken and why
