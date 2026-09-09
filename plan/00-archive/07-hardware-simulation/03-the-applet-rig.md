---
tags:
  - type/plan/task
  - scope/yubikey
  - scope/nix
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/01-grilling-hardware-test-doubles]]"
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
> folder deletion and a few lines of `flake.nix`. See [[plan/00-archive/07-hardware-simulation/README]].

# Tasks
- [x] Package a Java Card runtime and at least one OpenPGP applet, behind `vpcd` --
      timeboxed on purpose; see Outcome
- [ ] Drive it with the real `oct`: PIN change, touch policy, keygen, factory reset --
      **N/A**, moved to the bespoke double, see
      [[plan/00-archive/07-hardware-simulation/06-the-virtual-reader]]
- [ ] Expose as an opt-in flake output and a dev-shell entry, explicitly non-gating, with
      its absence in CI recorded rather than silently tolerated -- **N/A**, see 06
- [ ] Keep the rig free of cryptid's vocabulary and imports -- **N/A**, see 05 and 06
- [ ] Package a PIV applet and drive it with `age-plugin-yubikey` -- **N/A**, see 06
- [x] If the timebox expires: build the bespoke applet-level double instead, and amend
      ADR-0052 with which route was taken and why -- ADR-0052 amended (below); the double
      itself is [[plan/00-archive/07-hardware-simulation/05-the-applet-responder|its own tasks]]

# Outcome

**The timebox expired before any Nix was written**, on a licensing wall rather than a
packaging one. jCardSim itself is no obstacle -- `com.licel:jcardsim` ships a
self-contained "-all" jar on Maven Central, fetchable by URL, no Maven dependency
resolution needed. Every open Java Card OpenPGP/PIV applet (SmartPGP, PivApplet, NeoPGP)
is the obstacle one layer down: each compiles against Oracle's Java Card Development Kit,
distributed only behind a click-through EULA with conditional redistribution terms -- no
stable fetchable URL, unreachable from a network-less sandboxed build, and unvendorable
into this repository without carrying Oracle's terms into it. This is the same shape of
problem that keeps nixpkgs from packaging Oracle's own JDK -- except Java Card has no
OpenJDK-equivalent free reimplementation of the platform API to compile against instead.
A licensing wall, not a fragile build a patch or two would fix, so the timebox closes here
rather than after a round of trial and error against it.

Recorded as an amendment to
[ADR-0052](../../docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary.md).
The fallback it already named -- a bespoke applet-level double, still driven by the real
`oct`/`ykman` over a real `vsmartcard-vpcd` -- is real implementation work in its own
right (an APDU responder for the OpenPGP and PIV command subset those two tools send), so
it is split out rather than left to accrete onto this one's now-superseded checklist:
[[plan/00-archive/07-hardware-simulation/04-the-isolation-harness]],
[[plan/00-archive/07-hardware-simulation/05-the-applet-responder]], and
[[plan/00-archive/07-hardware-simulation/06-the-virtual-reader]].
