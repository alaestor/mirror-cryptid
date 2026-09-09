---
tags:
  - type/plan/segment
  - scope/nix
blocked-by: []
---

`nix run .#schema-simulated` now applies `tests/schema/valid/protocol-v0.1.0.nix` end to
end against the hardware double, YubiKey provisioning of both applets included. That is
the state segment 14 assumed it already had, and did not: until the four fixes preceding
this segment, the tool did not build, and once it built it could not complete a single
apply for any fixture.

So the milestone's live-fire task is no longer waiting on capability. What remains is
coverage and trust: a simulation nobody runs proves nothing, and a fixture corpus where
nine of sixteen entries can be applied is a corpus that hides its own gaps.

Done looks like: every `tests/schema/valid/` fixture is either applicable against the
double or explicitly marked as evaluation-only with a reason, and something in CI notices
when that stops being true.

# Associated Tasks
