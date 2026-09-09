---
tags:
  - type/plan/task
  - scope/ssh
  - scope/nix
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/19-the-ctap2-applet-enforces-user-verification]]"
---

# Close the simulated FIDO2 landing fixture

The simulated SSH landing is complete only when every applet path exists. The acceptance
claim requires an end-to-end run, not one successful isolated APDU.

## Tasks

- [x] Run `nix run .#schema-simulated -- tests/schema/valid/protocol-v0.1.0.nix` and
  confirm it enrolls and lands `alice/card-login/yubikey-primary`.
- [x] Run the resulting proof path through the simulated reader. It must sign with the
  enrolled credential and verify against the recorded public key.
- [x] State the remaining fidelity limit in the result: this proves CTAP2 over PC/SC,
  not USB HID framing, real touch hardware, or Yubico attestation.

The full fixture enrolls, proves, and records `alice/card-login/yubikey-primary`, then
materializes every downstream group and output. The double covers CTAP2 over PC/SC. It does
not cover USB HID framing, real touch hardware, or Yubico attestation.
