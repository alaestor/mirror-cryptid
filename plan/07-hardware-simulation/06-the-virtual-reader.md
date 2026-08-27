---
tags:
  - type/plan/task
  - scope/yubikey
  - scope/nix
status: todo
blocked-by:
  - "[[plan/07-hardware-simulation/04-the-isolation-harness]]"
  - "[[plan/07-hardware-simulation/05-the-applet-responder]]"
---

The half of tier two that has a socket in it: put
[[plan/07-hardware-simulation/05-the-applet-responder|the responder]] behind
`vsmartcard-vpcd` so the real pinned `oct` and `ykman` drive it unmodified over a real PC/SC
virtual reader, inside [[plan/07-hardware-simulation/04-the-isolation-harness|the harness]].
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
- [ ] Write the vpcd client: framing, control opcodes, and the socket loop, dispatching into
      the responder
- [ ] Drive it with the real pinned `oct` and `ykman` under the harness, and assert the
      three claims end to end rather than only against the responder's own interface
- [ ] Expose as an opt-in flake output and a dev-shell entry, explicitly non-gating, with
      its absence in CI recorded rather than silently tolerated (the posture ADR-0052 set
      for tier two, and ADR-0063 restates for an unavailable harness)
- [ ] Keep the client free of cryptid's vocabulary and imports
- [ ] PIV applet driven by `age-plugin-yubikey` -- blocked: needs the age hardware path
      ([[plan/09-hardware-credentials]]). Revisit once that lands.
- [ ] Update `docs/tooling.md`'s uncoverable list and `docs/adr/0052-*` if building this
      surfaces a claim that turns out not to be provable even by a bespoke double
