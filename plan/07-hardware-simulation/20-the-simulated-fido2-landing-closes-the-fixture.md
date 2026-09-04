---
tags:
  - type/plan/task
  - scope/ssh
  - scope/nix
status: todo
blocked-by:
  - "[[plan/07-hardware-simulation/19-the-ctap2-applet-enforces-user-verification]]"
---

Close the simulated SSH landing only after the applet paths it needs exist.
The acceptance claim is an end-to-end run, not a successful isolated APDU.

# Tasks

- [ ] Run `nix run .#schema-simulated -- tests/schema/valid/protocol-v0.1.0.nix`
      and confirm it enrolls and lands `alice/card-login/yubikey-primary`.
- [x] Run the resulting proof path through the simulated reader. It must sign
      with the enrolled credential and verify with the recorded public key.
- [ ] State the remaining fidelity limit in the result: this proves CTAP2 over
  PC/SC, not USB HID framing, real touch hardware, or Yubico attestation.

The full fixture now enrolls `alice/card-login/yubikey-primary`, proves it by signature,
and records it. The run still exits later because the age recipients group cannot resolve
the public artifact produced by `alice/laptop-age/yubikey-primary`; task 20 stays open.
