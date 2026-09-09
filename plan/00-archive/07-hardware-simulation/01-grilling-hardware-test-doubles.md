---
tags:
  - type/plan/task
  - scope/yubikey
  - scope/nix
status: done
blocked-by: []
---

Settle what cryptid's hardware test doubles are, and -- more important -- what claims they
are permitted to support. A fake that quietly overstates its fidelity is worse than no
fake, because provisioning code that passes against it gets deployed against a real token
exactly once.

## Context

The survey in `__git-ignored-legacy-files/YubiKey Mocking and Simulation Tools.json` maps
the option space: jCardSim as a generic Java Card runtime, NeoPGP / SmartPGP as OpenPGP
applets, PivApplet or OpenFIPS201 for PIV, vsmartcard to expose any of them as a PC/SC
reader, virtual-fido for CTAP2, SoftHSM2 if only PKCS#11 matters. It is a jumping-off
point, not an answer -- every claim in it wants verifying against the actual tools before
anything is built on it.

The user has accepted that touch policy cannot be simulated by the applet route, which
promotes "write our own" from a fallback to a live candidate.

## Where it lives, already decided

**In this project, for now, exposed as its own flake output** rather than as a separate
repository. Nucleus is the precedent: a general-purpose thing, vendored, and negotiable
precisely because vendoring keeps the negotiation cheap. A second repo bought nothing
today except a lock bump on every iteration, during exactly the period when both sides
move daily.

The constraint that keeps extraction cheap is worth enforcing from the first line, and is
worth enforcing on its own merits regardless: **the harness imports nothing from cryptid
and speaks none of cryptid's vocabulary.** No credentials, no artifacts, no generations --
tokens, applets, APDUs, and CTAP. Its own top-level directory, its own package and
flake-parts module, consumed by cryptid the same way any other flake output is. Extracting
it later is then a folder deletion and a few lines of `flake.nix`, not a rewrite.

When to extract is not decided and does not need to be. The signals: a second consumer
appears, it stops changing weekly, or its closure becomes a real tax on cryptid's checks.

Note that how much there is to extract is itself downstream of this grilling. A layered
answer -- off-the-shelf applets for the credential paths, a small shim for the device
lifecycle -- leaves almost nothing standalone-shaped. A full CTAP2 authenticator plus a
PC/SC virtual device that models touch is a project in its own right.

## Questions to settle

- **What must a fake prove?** Name the claims first, then pick the tool that supports
  them. Candidates: that our APDU sequences are well-formed; that provisioning is
  idempotent and ordered correctly; that a plugin refuses sensibly when a token is absent,
  wrong, or already provisioned; that secrets reach the tool by file or descriptor and
  never by argv. Note which of these need a *card* at all, versus a fake `oct`/`ykman`
  binary.
- **Off-the-shelf, bespoke, or layered?** The realistic answer may be layered: a bespoke
  fake for the device lifecycle nothing else implements, an applet rig for the credential
  paths where fidelity to a real applet is the whole point. Two mechanisms is a cost;
  pretending one covers both is a bigger one.
- **What does a bespoke fake speak?** PC/SC via vsmartcard's virtual reader, an
  intercepting `pcscd`, a fake binary standing in for `oct`/`ykman`/`age-plugin-yubikey`,
  or a USB-level device. Each buys a different amount of realism at a different cost, and
  the cheapest one that supports the claims above wins.
- **Where does it run?** `nix flake check` is sandboxed: no `pcscd` socket, no USB, and a
  JVM is a heavy closure. Is this a flake check, an opt-in check outside the sandbox, or a
  dev-shell-only harness? ADR-0018 already made `selftest` a flake check -- whether the
  hardware harness can meet that bar is a real question, not a formality.
- **How does a plugin get pointed at the fake?** An environment variable, a schema field,
  and a `$PATH` shim are all possible, and only one of them is acceptable: any switch that
  can be flipped in production is a way to convince cryptid a real token was provisioned
  when it wasn't. Threat-model this before choosing.
- **What is recorded as uncoverable?** Touch, attestation against Yubico's roots, real
  entropy, and firmware behaviour. This list belongs in `docs/`, and something -- the
  harness itself, ideally -- should make it hard to forget which tests are running against
  a fake.
- **Does real-hardware testing get a story at all?** A manual checklist an operator runs
  against a real token before a release, in the spirit of segment 02's manual recovery
  walkthrough, may be the honest complement to a fake that cannot prove touch.

> [!TIP]
> Almost every question here turns on the state of external tooling. See [[plan/README]]'s
> grilling-task convention -- ask for a fresh search-agent transcript rather than trusting
> the existing one, which is a survey from 2026-08 and was not verified.

# Tasks
- [x] Enumerate the claims a hardware double must support, before choosing any tool
- [x] Verify the survey's key claims empirically -- `oct`'s surface and nixpkgs' coverage
      checked directly; the applet rig's claims are verified *by building it*, which is
      [[plan/00-archive/07-hardware-simulation/03-the-applet-rig]]'s timebox rather than a prerequisite
      to it
- [x] Settle off-the-shelf vs. bespoke vs. layered, with the device-lifecycle gap named
      explicitly in the argument
- [x] Settle where the harness runs and whether it can be a flake check
- [x] Keep the harness free of cryptid's vocabulary and imports, so the flake output stays
      extractable
- [x] Settle how a plugin is pointed at a double, without creating a production footgun
- [x] ADR for what simulated hardware is permitted to prove, and what it is not
- [x] Record the uncoverable list in `docs/tooling.md`, and the manual-verification story
      if the grilling decides there is one
- [x] Write the implementation task(s) this grilling turns out to need

# Outcome

ADR-0052 (layered at the applet boundary, and what neither tier may prove), ADR-0053
(substitution happens outside cryptid's code; a double never turns a `selftest` check
green), ADR-0054 (applet provisioning declared by presence, PIN provenance follows), and
ADR-0055 (cryptid touches only the applets it was told to touch). `docs/tooling.md` gained
the uncoverable list and the Yubico-only boundary; `docs/plugins.md`, `docs/schema.md`, and
`docs/state.md` gained per-applet provisioning; `CONTEXT.md` gained *applet*,
*provisioning*, *landing*, and *double*.

The manual real-hardware checklist is **deliberately not written**. It covers exactly the
uncoverable list and can only be exercised during the first live-fire migration onto a real
token, which is gated on cryptid being close to feature-complete. A checklist nobody is in
a position to run is not a control.
