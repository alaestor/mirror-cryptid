---
tags:
  - type/plan/task
  - scope/yubikey
  - scope/nix
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/03-the-applet-rig]]"
---

Tier two of [[docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary|ADR-0052]],
by its fallback route: 03's timebox expired on a licensing wall (Oracle's Java Card
Development Kit, not fetchable from a sandboxed build and not vendorable into this
repository), not a fragile build. This task is the half of that fallback that has no
transport in it -- an APDU responder, bytes in and bytes out, holding the applet state a
real card would hold. [[plan/00-archive/07-hardware-simulation/06-the-virtual-reader]] puts it behind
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
> [[plan/00-archive/07-hardware-simulation/README]]. This constraint outlives the pivot from 03 --
> it was never about jCardSim or Oracle's kit, it is about what this repository is allowed
> to know about.

# Tasks
- [x] Verify the exact APDU shapes against the OpenPGP card and PIV specifications, not
      against `oct`/`ykman` source -- the double stands in for a card, not for a tool's
      assumptions about one
- [x] Build the responder for the OpenPGP command subset: PIN change, admin PIN change,
      factory reset, retry-counter decrement and block
- [x] Build the responder for the PIV subset: PIN and PUK change, management-key change by
      real `GENERAL AUTHENTICATE` mutual authentication, reset
- [x] Unit tests driving the responder with raw command APDUs -- no socket, no `pcscd` --
      for the claims tier one cannot make: a sequence leaves the applet holding a subkey, a
      retry counter decrements and then blocks, a reset destroys key material
- [x] Keep the responder free of cryptid's vocabulary and imports

# Outcome

`hardware-double/responder/` -- `apdu.py` (an ISO 7816-4 command/response shape shared by
both applets, no card- or vendor-specific vocabulary), `openpgp.py`, `piv.py`, and
`des.py` (a pure, dependency-free 3-key Triple DES-ECB, since no stdlib module offers DES
and the management-key handshake in SP 800-73-4 Part 2 Appendix A.2 needs it -- verified
against the FIPS 81 single-DES test vector and the spec's own worked example, not
vendored). Each applet module's docstring names the exact section of the OpenPGP card
3.4.1 spec or SP 800-73-4 Part 2 verified for every command it handles, and Yubico's own
PIV APDU reference for `INS 'FB'` reset, which is proprietary and outside NIST's document.

Retry counters decrement on failure and block at zero rather than going negative,
`VERIFY`/`CHANGE REFERENCE DATA`/`RESET RETRY COUNTER` all update them per-spec, and
`TERMINATE DF`+`ACTIVATE FILE` (OpenPGP) and `INS 'FB'` (PIV, gated on both PIN and PUK
being blocked, matching Yubico's own precondition) both reset applet state to factory
defaults -- destroying any subkey or key-slot material generated beforehand.

Tests live at `tests/test_hardware_double_responder.py`, discovered by `checks.unit`
alongside cryptid's own suite: the constraint from the task note was that the
*responder's* imports stay clear of cryptid, not that its tests need a separate runner, so
the test file path-hacks `hardware-double/` onto `sys.path` itself rather than the
responder depending on cryptid's `PYTHONPATH` convention. It has its own tests for each of
the three claims tier one cannot make (a sequence leaves the applet holding a subkey, a
retry counter decrements then blocks, a reset destroys key material) for both applets,
plus the PIV mutual-authentication handshake exercised end-to-end via the responder rather
than asserted against directly -- a handshake that always succeeded would make the
reset-destroys-key-material claim untestable.

`hardware-double/flake-module.nix` gained `packages.hardware-double-responder`: a plain
copy of the (stdlib-only, build-system-free) source tree into an importable path. Nothing
consumes it yet -- 06's virtual reader is the first caller, by putting it on a
`PYTHONPATH` -- so this is a package reference waiting for that caller rather than a
relative-path reach into a sibling directory when it lands. `nix flake check`'s
`checks.unit` and `checks.format` both pass with the new files in place; `nix build
.#hardware-double-responder` builds.
