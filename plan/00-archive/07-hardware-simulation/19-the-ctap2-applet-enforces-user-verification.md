---
tags:
  - type/plan/task
  - scope/ssh
  - scope/nix
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/18-the-ctap2-applet-enrolls-and-uses-resident-credentials]]"
---

Support the fixture's `-O verify-required` policy. The double uses a fixed
simulated PIN and no physical interaction, retry counter, biometric state, or
token persistence. It must still speak CTAP2's pinUvAuthProtocol correctly:
libfido2 validates its ECDH, AES-CBC, and HMAC exchange. This proves Cryptid's
requests and refusal handling, not real-token PIN UX or hardware enforcement.

# Tasks

- [x] Implement the narrow `authenticatorClientPIN` (`0x06`) flow required by
      pinned `ssh-keygen`, with real protocol cryptography around the fixed
      simulated PIN.
- [x] Gate enrollment and assertions that request user verification. Test
      success, an invalid PIN proof, and a request with no proof.
- [x] Run the verification path only in `hardware-double-harness`.
