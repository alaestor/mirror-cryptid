---
tags:
  - type/plan/task
  - scope/yubikey
  - scope/nix
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/04-the-isolation-harness]]"
  - "[[plan/00-archive/07-hardware-simulation/05-the-applet-responder]]"
---

The half of tier two that has a socket in it: put
[[plan/00-archive/07-hardware-simulation/05-the-applet-responder|the responder]] behind
`vsmartcard-vpcd` so the real pinned `oct` and `ykman` drive it unmodified over a real PC/SC
virtual reader, inside [[plan/00-archive/07-hardware-simulation/04-the-isolation-harness|the harness]].
This is where the fidelity that survived the pivot from 03 actually gets claimed: the tools
are real and unpatched, and the reader is a real PC/SC reader.

**The vpcd wire client is written from scratch; it does not build on `vicc`.**
`vsmartcard-vpcd` ships more than a protocol daemon -- `vicc` is a Python virtual ICC with
an ISO 7816-4 filesystem and APDU-dispatch framework, used upstream to fake ePass and nPA.
It was considered and rejected as a foundation: OpenPGP-card and PIV are BER-TLV data-object
models under `GET`/`PUT DATA` and `GENERAL AUTHENTICATE`, not classic elementary files, so
its object model buys little beyond the socket loop while adding a dependency on an
unversioned internal API. The wire protocol is small enough to own outright -- TCP,
two-byte big-endian length-prefixed frames, and one-byte control opcodes for power on, power
off, reset, and ATR. ADR-0052's amendment says `vsmartcard-vpcd` remains the transport, and
the transport is what is borrowed: the wire protocol and the PC/SC `libifdvpcd.so` driver,
not `vicc`'s object model.

Two facts inherited from 03, both of which move work between tiers if they come out badly:
whether `oct admin touch` ("if supported") works against this double at all, and that retry
counters have no `oct` path, so they stay with the `ykman` stand-in.

> [!CAUTION]
> Every invocation of a real tool goes through the harness. See ADR-0063 -- the reader name
> is not the safety property.

# Tasks
- [x] Write the vpcd client: framing, control opcodes, and the socket loop, dispatching into
      the responder
- [x] Drive it with the real pinned `oct` and `ykman` under the harness, and assert the
      three claims end to end rather than only against the responder's own interface
- [x] Expose as an opt-in flake output and a dev-shell entry, explicitly non-gating, with
      its absence in CI recorded rather than silently tolerated (the posture ADR-0052 set
      for tier two, and ADR-0063 restates for an unavailable harness)
- [x] Keep the client free of cryptid's vocabulary and imports
- [x] PIV applet driven by `age-plugin-yubikey` -- the responder-side gap this item
      originally named closed first
      ([[plan/00-archive/07-hardware-simulation/08-the-piv-responder-generates-keys]]: real P-256
      keygen, retired-slot key references, and certificate storage all now work, confirmed
      with a real `ykman piv keys generate`/`certificates generate` sequence against the
      double), then a second, `client.py`-own gap surfaced right behind it:
      `age-plugin-yubikey --identity --serial ... --slot ...`, run against the same card
      in the same harness session right after that `ykman` sequence, failed with `PC/SC
      error: The requested protocols are incompatible with the protocol currently in use
      with the smart card`. Root-caused, not just reproduced: `ATR` (module-level constant
      above) declared T=0 only, which `ykman`/`oct` never noticed (both request T0|T1, so
      pcscd happily gave them T=0) but `age-plugin-yubikey`'s own dependency
      (`yubikey.rs`, via the `pcsc` crate) requests `Protocols::T1` specifically, matching
      a real YubiKey -- pcscd's `SCardConnect` refuses that against a T=0-only ATR. Fixed
      by giving `ATR` real T=1 interface bytes (TD1/TD2) and a correct TCK, found by
      tracing pcsclite's own `ATRDecodeAtr` (`src/atrhandler.c`) against a first, wrong,
      attempt that put the "TDi present" flag in the wrong bit of Y1 (7816-3's own
      TA/TB/TC/TD bit order is low-to-high, '1/2/4/8', not high-to-low) and so was
      silently parsed as T=0 regardless. Verified for real: `ykman piv keys
      generate`/`certificates generate` then `age-plugin-yubikey --identity --serial ...
      --slot ...`, all three in one harness session, now succeed end to end and print a
      real `AGE-PLUGIN-YUBIKEY-...` identity.
- [x] Update `docs/tooling.md`'s uncoverable list and `docs/adr/0052-*` if building this
      surfaces a claim that turns out not to be provable even by a bespoke double

# Outcome

`hardware-double/reader/client.py` -- the vpcd wire client, verified against
`vsmartcard/virtualsmartcard/src/vpcd/vpcd.c`/`vpcd.h` directly rather than against
`vicc`, and against a real `pcscd`/`opensc-tool` before either `oct` or `ykman` were ever
pointed at it. `Card` owns both of 05's applets and does only SELECT itself (AID
prefix/suffix matching, since `ykman` selects PIV on its bare 5-byte RID rather than the
full registered AID); everything else is handed to whichever applet SELECT last chose.

Getting the real tools to actually see the double took more than wiring the socket
together -- three gaps, all found empirically by running `oct`/`ykman` against the double
and reading what they expected next, none reachable by reasoning about the spec alone:

- **`oct` needs a real Application Related Data DO, not just an AID.** `GET DATA 006E`
  now nests Historical Bytes (`5F52`, read out of ART itself by the `openpgp-card` crate,
  not the ATR -- see `openpgp.py`'s own comment on where in the crate's source this was
  confirmed), Extended Capabilities (`C0`) and PW Status Bytes (`C4`, live retry counters,
  also directly readable on their own tag) under Discretionary Data Objects (`73`). The
  ATR itself needed real, spec-conforming historical bytes too (the `openpgp-card` crate's
  own `test_yk4` vector, reused verbatim) -- a zero-historical-bytes ATR is rejected
  outright by real PC/SC clients even though 05's own responder never needed one.
- **`ykman`'s PIV session start reads a proprietary GET DATA object before anything else.**
  `piv.py` gained GET DATA (`INS 'CB'`) returning "file not found" for every object,
  which is exactly the status `ykman`'s own `get_pivman_data` treats as "no data yet,
  start blank" -- not an error worth surfacing, and not a gap worth modelling every PIV
  object to close.
- **`pcscd`'s own reset semantics were being modelled backwards.** The vpcd `RESET`
  control opcode was wiping both applets back to *factory* defaults, as if a power cycle
  destroyed non-volatile state the way a real card's TERMINATE DF/ACTIVATE FILE or
  Yubico's `INS 'FB'` reset do. It doesn't: a real card's PIN/PUK values, retry counters,
  and generated keys survive a power cycle, only the *verified* session state does not.
  This was wrong long enough to pass every earlier single-command check, and only
  surfaced once self-test.sh ran two real `oct pin set-admin` invocations back to back in
  one harness session -- `pcscd` resets the card between the first's disconnect and the
  second's connect, so the second invocation saw its predecessor's own just-changed PIN
  already gone. Both applets now have a `deselect()` distinct from `reset()`, and the vpcd
  `RESET` handler calls the former.

Two more bugs were specific to `client.py`'s own connect-then-run sequencing, not to the
responder: PIV AID matching needed to accept the incoming AID as a prefix of the
registered one as well as the reverse (fixed by `_aid_matches`'s bidirectional
`startswith`); and a real race in `pcscd`'s `IFDHICCPresence` polling, where a command run
immediately after the reader connects could see "card not present" even though the double
was fully live. That race is closed by waiting on an `atr_served` event (set the first
time `pcscd`'s own presence poll answers an ATR request) plus a short fixed margin after
it fires -- the event alone still left roughly a 1-in-10 failure, closed empirically by
adding the margin and rerunning until it wasn't reproducible in ten consecutive tries.

`hardware-double/reader/self-test.sh` drives the three claims tier one cannot make (an
OpenPGP admin-PIN change that survives a factory-reset round trip; a PIV PIN/PUK retry
counter that blocks and a reset, gated on both counters blocked, that restores the
defaults) through the real, unpatched `oct`/`ykman`. Each claim runs as *one* shell script
inside a single harness invocation rather than as several separate `run` calls in
sequence, because every `run` call spins up its own `pcscd` and its own fresh `Card()` --
state does not survive between them, so a claim that depends on state changing across
multiple real-tool invocations has to make every one of those invocations from inside the
same session. `subprocess.run`'s default `close_fds=True` also had to be turned off, since
it silently breaks a caller passing COMMAND a process-substitution path
(`oct pin --admin-pin-old <(...)`) by closing that FD before exec.

Opt-in and explicitly non-gating: `packages.hardware-double-reader`,
`packages.hardware-double-reader-self-test`, and matching `apps.*` in
`hardware-double/flake-module.nix`, with `devShells` pulling in `oct`/`ykman`/`opensc` for
manual driving. Never wired into `checks.unit` -- its absence from CI is a recorded skip
(exit 77, matching the harness's own `run.sh`), not a silent pass, per ADR-0052/ADR-0063.
`nix build .#checks.x86_64-linux.unit .#checks.x86_64-linux.format` both pass with 06's
files in place; `nix run .#hardware-double-reader-self-test` passed all three claims in
every run tried, including several back-to-back to confirm the timing/state fixes above
hold rather than being one lucky run.

Task 6 (`docs/tooling.md`/`docs/adr/0052-*`) closes with the empirical gaps folded into
this outcome, not a new documented limitation: once the discovery-layer and reset-
semantics gaps above were fixed, all three claims held end to end through the real tools,
so nothing turned out to be unprovable even by this double. PIV via `age-plugin-yubikey`
(task 5) is now closed too, one session later: the T=1 ATR gap above was the only thing
left blocking it, found and fixed by driving `age-plugin-yubikey` for real against the
double and tracing `pcsclite`'s own ATR-decoding source, not by reasoning about the ISO
7816-3 spec alone -- the same idiom that closed this task's first three gaps.
[[plan/00-archive/09-hardware-credentials/04-age-on-the-piv-applet]] no longer inherits this block.
