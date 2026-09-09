---
tags:
  - type/plan/task
  - scope/ssh
  - scope/nix
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/17-the-ctap2-applet-answers-get-info]]"
---

Model the credential lifecycle that the SSH fixture uses. This is stateful
CTAP2 semantics, not a canned enrollment reply. It must use real Ed25519 keys
through `cryptography`, per ADR-0074.

# Tasks

- [x] Trace pinned `ssh-keygen` and libfido2's exact `authenticatorMakeCredential`
      (`0x01`) and `authenticatorGetAssertion` (`0x02`) requests, including the
      attestation fields OpenSSH validates.
- [x] Implement enrollment and assertion signing with stored credential ID,
      relying-party ID, user handle, and public key. Reject malformed requests
      and unknown credentials.
- [x] Implement discoverable credential enumeration needed by `ssh-keygen -K`.
      Keep its scope to the fixture's resident SSH credential.
- [x] Add unit tests that validate a signature with the enrolled public key and
      prove unknown or wrong-RP assertions cannot use it.
- [x] Prove enrollment and assertion only inside `hardware-double-harness`.

Ordinary enrollment and assertion now work in the harness. Resident enrollment
first sends `authenticatorGetAssertion` with no credentials and user presence
disabled to probe credential protection. Pinned OpenSSH refuses to create the
resident key when that probe returns `CTAP_ERR_NO_CREDENTIALS`. Implement
credential protection with the user-verification task, not as a fake
assertion.
