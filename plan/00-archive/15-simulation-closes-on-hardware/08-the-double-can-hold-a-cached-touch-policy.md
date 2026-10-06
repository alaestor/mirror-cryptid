---
tags:
  - type/plan/task
  - scope/nix
status: done
blocked-by:
  - "[[plan/15-simulation-closes-on-hardware/04-every-valid-fixture-is-applicable]]"
---

`tests/schema/valid/landing-age.nix` declares `touchPolicy = "always"` because the double's
PIV applet reports firmware 4.0.0 (`hardware-double/responder/piv.py`, `_REPORTED_VERSION`)
and `cached` needs 4.3. The fixture wanted `cached`; task 04 changed it rather than change
the double, because raising a reported firmware version has a blast radius of its own --
every other capability gate keyed off that number moves with it.

The goal is narrow, and worth saying plainly because the obvious reading is wrong: this is
not a test of the double, and not a test of touch behaviour. Nobody presses anything in
simulation and nothing here proves a YubiKey enforces a policy. What is under test is
**cryptid** -- that a `cached` landing survives the schema, reaches the applet as the right
command, and reads back as `cached` afterwards. The double is a mirror; all it has to do is
be able to hold the value.

# Tasks
- [x] Raise `_REPORTED_VERSION` to a firmware that admits `cached`, and check what else in
      the responder branches on the version
- [x] Restore `touchPolicy = "cached"` in `landing-age.nix` and drop the comment explaining
      why it could not be
- [x] Confirm the policy is observable after apply -- a landing that silently degrades to
      `always` would pass a rehearsal that only checks exit codes

YK4 discovery falls back from the unimplemented Management applet to OTP, then
requests DeviceInfo with `READ CONFIG` (`1D`). Firmware 4.3 exposed that
request; the responder now returns the required metadata. The real-tool reader
test, `landing-age.nix`, `protocol-v0.1.0.nix`, and the direct schema corpus pass.
The responder's attestation test reads the generated slot back and checks the encoded PIN
and touch policies. A successful apply can no longer hide a downgrade from `cached` to
`always`.
