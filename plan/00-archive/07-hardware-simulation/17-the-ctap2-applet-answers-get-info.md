---
tags:
  - type/plan/task
  - scope/ssh
  - scope/nix
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/16-the-fido2-responder-answers-ctap2]]"
---

Build the CTAP2 transport foundation for the simulated FIDO applet. Task 16
proved libfido2 and OpenSSH reach the AID through PC/SC. This task makes the
first CTAP request, `authenticatorGetInfo`, succeed. It does not create a
credential.

# Tasks

- [x] Trace libfido2's `NFCCTAP_MSG` request and response framing against the
      CTAP2 specification and source. Record the APDU class, instruction,
      status handling, and the leading CTAP status byte. Do not infer them from
      the stage-1 `SELECT` exchange.
- [x] Implement `authenticatorGetInfo` (`0x04`) in `CTAPApplet`, including the
      smallest honest CBOR capability map needed by pinned `ssh-keygen`.
- [x] Add focused unit tests for valid framing, malformed APDUs, unsupported
      CTAP commands, and the advertised capabilities.
- [x] Run `ssh-keygen -t ed25519-sk` only inside `hardware-double-harness` and
      confirm it advances past its current `FIDO_ERR_INVALID_COMMAND` from
      `makeCredential`.

libfido2 sends `80 10 00 00` with the CTAP command as APDU data. The reply
starts with a CTAP status byte before CBOR and ends with `SW_OK`. The live
harness trace shows `GetInfo` succeeds, then `ssh-keygen` sends
`authenticatorMakeCredential` (`0x01`) and receives this applet's intentional
`CTAP_ERR_INVALID_COMMAND` response. No host PC/SC service was used.
