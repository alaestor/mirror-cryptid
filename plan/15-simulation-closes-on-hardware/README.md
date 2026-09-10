---
tags:
  - type/plan/segment
  - scope/core
blocked-by: []
---

`nix run .#schema-simulated` applies `tests/schema/valid/protocol-v0.1.0.nix` end to end
against the hardware double in about 72 seconds, YubiKey provisioning of both applets included.
That is the capability segment 14 assumed it already had.

What it does not have is a *rehearsal*. The live-fire task's checklist has five items and
the simulation covers one of them: `apply`. `proof`, `verify`, and `probe` after the fact
have never run against the protocol, on the double or anywhere -- and the first attempt to
run them found that two of the three cannot be aimed at a whole protocol at all, and that
the third has no command.

This segment exists so that the live-fire run is a repeat of something already done, rather
than the first performance. Everything here is reachable in simulation; none of it needs a
real token.

Done looks like: the whole ceremony -- plan, apply, proof, verify, probe, recover -- runs
against the double in one command, over a fixture corpus that is either applicable or
explicitly marked otherwise, with something in CI that notices when that stops being true.

# Associated Tasks
