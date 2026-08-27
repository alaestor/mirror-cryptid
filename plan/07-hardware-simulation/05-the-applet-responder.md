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
repository), not a fragile build. This task is the half of that fallback that has no
transport in it -- an APDU responder, bytes in and bytes out, holding the applet state a
real card would hold. [[plan/07-hardware-simulation/06-the-virtual-reader]] puts it behind
a virtual reader afterwards.

The split is not bookkeeping. The responder is pure, hermetic, and testable by feeding it
command APDUs directly, so it gates `nix flake check` like any other check; the transport
wants a daemon and a namespace and cannot. Building it first also means the state machine
is settled before anything real is pointed at it.

The claim this tier exists to prove is about the *token's* state machine: that an APDU
sequence actually leaves the applet holding a subkey, that a retry counter decrements on a
bad PIN, that a reset destroys keys. A double we wrote proves our tools behave against a
model of that state machine, not that a real applet's does -- ADR-0052's own stated cost of
this route, restated here so it is not rediscovered as a surprise partway through.

## What to model, and what not to

Scope this to the APDUs `oct pin`/`system factory-reset` and `ykman piv reset`/
`access change-pin`/`change-puk`/`change-management-key` actually send against a real
card -- verify the exact command/response bytes against the OpenPGP card 3.4 specification
and NIST SP 800-73 (PIV) rather than against either tool's source, since the double's job
is to look like a *card*, and a tool bug it happened to compensate for is not a card
behaviour to preserve. Retry counters need real decrement-then-block semantics, since that
is one of the two claims tier one cannot make on its own. Touch policy can be *stored*, per
ADR-0052, never enforced.

`ykman piv access change-management-key` is not a state toggle: it is SP 800-73-4 §4.2.1's
`GENERAL AUTHENTICATE` witness/challenge mutual authentication over 3DES, against the
default 24-byte management key already present in `tests/hardware_fakes.py`'s fake `ykman`.
It is in scope and needs implementing, not stubbing -- a handshake that always succeeds
would make the reset-destroys-key-material claim untestable, since a real reset restores
that key to its default.

> [!NOTE]
> The responder imports nothing from cryptid and speaks none of cryptid's vocabulary --
> cards, applets, and APDUs, nothing else. Its own top-level directory, its own package and
> flake-parts module, consumed like any other flake output, so extracting it later is a
> folder deletion and a few lines of `flake.nix`. See
> [[plan/07-hardware-simulation/README]]. This constraint outlives the pivot from 03 --
> it was never about jCardSim or Oracle's kit, it is about what this repository is allowed
> to know about.

# Tasks
- [ ] Verify the exact APDU shapes against the OpenPGP card and PIV specifications, not
      against `oct`/`ykman` source -- the double stands in for a card, not for a tool's
      assumptions about one
- [ ] Build the responder for the OpenPGP command subset: PIN change, admin PIN change,
      factory reset, retry-counter decrement and block
- [ ] Build the responder for the PIV subset: PIN and PUK change, management-key change by
      real `GENERAL AUTHENTICATE` mutual authentication, reset
- [ ] Unit tests driving the responder with raw command APDUs -- no socket, no `pcscd` --
      for the claims tier one cannot make: a sequence leaves the applet holding a subkey, a
      retry counter decrements and then blocks, a reset destroys key material
- [ ] Keep the responder free of cryptid's vocabulary and imports
