---
tags:
  - type/plan/segment
  - scope/yubikey
  - scope/nix
blocked-by: []
---

Decide what a fake YubiKey is, build it, and be explicit about what it is not allowed to
prove. Everything hardware-shaped after this segment -- the device plugin, declarative
provisioning, card subkeys, PIV, FIDO2 resident keys -- is untestable in CI without it,
and each of those is a *provisioning* story, meaning the failure mode of getting it wrong
is a bricked token rather than a red test.

Not blocked on the plugin segments. It shares no code with them and could be grilled at
any point; it is numbered here because that is the order the work reads in.

## The shape of the problem

Three hardware paths, three applets, and no single fake covers them:

| Path | Applet | Tool | Candidate fake |
| --- | --- | --- | --- |
| PGP card subkeys | OpenPGP | `oct` | jCardSim + NeoPGP or SmartPGP, bridged to PC/SC by vsmartcard |
| age resident key | PIV | `age-plugin-yubikey` | jCardSim + PivApplet, same bridge |
| SSH resident key | FIDO2 / CTAP2 | `ssh-keygen -sk` | a bespoke CTAP2 applet on the same PC/SC reader ([[plan/00-archive/07-hardware-simulation/16-the-fido2-responder-answers-ctap2]]) |
| Device lifecycle | proprietary | `ykman` | nothing obvious |

That last row is the uncomfortable one. Reset, retry counters, touch policy, and
attestation are Yubico's own surface, not a generic applet's, so an off-the-shelf applet
rig may exercise all three *credential* plugins and leave the *device* plugin -- the one
whose mistakes brick tokens -- with no coverage at all.

## What is already decided

**The touch gap is accepted.** No Java Card API reaches GPIO, so a simulated applet has no
touch event to fire and touch-policy enforcement cannot be proven by that route. This is a
known, recorded limitation rather than a problem to solve, and the segment does not stall
on it.

It does, however, sharpen the alternative. A bespoke fake -- one that speaks only the APDU
and CTAP subset our tools actually send -- is not bound by Java Card's API surface, so it
*can* model touch as a controllable event, and it can model the proprietary device
lifecycle that no open applet implements. The trade is the usual one: a fake we wrote
proves our tools behave, not that a real YubiKey does. Which of those two failure modes is
worse is the grilling's central question.

Whatever gets built stays in this repository, exposed as its own flake output and
consumed where needed -- vendored the way nucleus is, and held at arm's length so that
extracting it later is a folder deletion and a few lines of `flake.nix`. The task note
records the reasoning and the constraint that keeps that true.

**The FIDO2 row above was rewritten after the fact.** It read "not jCardSim at all -- a
virtual authenticator", which is what ADR-0052 concluded and is wrong: it mistakes
CTAP-over-USB-HID for the whole of CTAP2. The contactless binding is ISO 7816 over PC/SC,
so FIDO2 is one more applet on the reader tier two already runs, not a separate rig. The
ADR's own FIDO2 amendment carries the correction and the evidence.

**Tier two is bespoke, and the table's candidates are closed.** The jCardSim route died in
03 on a licensing wall rather than a packaging one: every open Java Card applet compiles
against Oracle's Java Card Development Kit, which is neither fetchable from a sandboxed
build nor vendorable into this repository. `vsmartcard-vpcd` survives as the transport.
Tier two is therefore three tasks -- a harness, a responder, and a reader -- rather than one.

**Tier two is isolated by namespace, not by addressing.** It drives the destructive subset
of the real `oct` and `ykman` on machines where a real token is plugged in and a system
`pcscd` is already serving git signing, so the safety property has to be that no path to
real hardware exists inside the harness, rather than that no command names one. See
[[docs/adr/0063-a-hardware-double-is-isolated-by-namespace-not-by-addressing|ADR-0063]].
The harness is 04 because it lands before anything that could need it.

Background survey:
`__git-ignored-legacy-files/YubiKey Mocking and Simulation Tools.json`.

# Associated Tasks

%% LANDMARK %%
