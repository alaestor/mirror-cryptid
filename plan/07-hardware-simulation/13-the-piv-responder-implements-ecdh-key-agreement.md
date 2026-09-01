---
tags:
  - type/plan/task
  - scope/age
status: todo
blocked-by:
  - "[[plan/07-hardware-simulation/12-the-piv-responder-gates-signing-on-pin-verification]]"
---

Close the PIV responder's other GENERAL AUTHENTICATE gap: `hardware-double/responder/piv.py`'s
`_general_authenticate` P1 `'11'` (ECCP256) branch only ever implements a raw ECDSA *sign*
(`_sign`) -- its own docstring already names the boundary ("since RSA/decrypt/key-agreement
are not modelled"). `age`'s decrypt path for a `age-plugin-yubikey` identity does not sign;
it asks the card to perform **ECDH key agreement** (the recipient's static P-256 private key
against the ephemeral public key `age` generated at encryption time) over that same
instruction and P1/P2, a different request/response shape than the raw-digest sign `_sign`
already handles.

**Found empirically, not by inspection**, while confirming
[[plan/07-hardware-simulation/12-the-piv-responder-gates-signing-on-pin-verification]]'s own
PIN gate against the real, unpatched `age`/`age-plugin-yubikey` (an `expect` script driving
`age`'s own terminal PIN prompt, since it has no stdin protocol): `age -r <recipient> -o
f.age plain` then `age -d -i identity -o out f.age` reaches the PIN prompt, accepts the
correct PIN, and only then fails with `age: error: yubikey plugin: Failed to decrypt
YubiKey stanza` -- confirming 12's PIN gate itself is not the problem, and that this is
purely a missing-operation gap, not a policy or authentication one.

**Why it matters:** without this, no `age -r .../age -d` round trip through the double can
ever succeed for a PIV-landed identity, regardless of policy correctness elsewhere --
`probe`/`apply`'s own empirical confirmation (task 09's `--pin-policy once` item) had to
stop at "the plugin discovers and reads the identity" for exactly this reason, never at "and
decrypts with it". Unclear yet whether any of `plan`'s existing acceptance claims for PIV/age
actually need a real decrypt through the double, or whether `probe`/`apply`'s own read-only
checks are enough and this is purely a completeness gap -- worth confirming before scoping
the implementation, not assumed.

# Tasks
- [ ] Confirm the exact ECDH request/response shape `yubikit.piv.PivSession.calculate_secret`
      sends (P1/P2, the request's own tag -- Appendix A.2's `'85'`/response-data-tag shape
      per SP 800-73-4, not `_sign`'s `'81'`-tagged digest), against `yubikit`'s own source
- [ ] Implement it in `PIVApplet._general_authenticate`'s ECCP256 branch, alongside (not
      replacing) `_sign` -- real ECDH via `cryptography`'s `ec.ECDH()`
      (`private_key.exchange`), per ADR-0074's real-crypto-library permission
- [ ] Gate it on `pin_verified`/the slot's `pin_policies`, the same way 12 gated `_sign`
- [ ] A real end-to-end check: `age -r <recipient>` then `age -d` through
      `hardware-double-harness`/`hardware-double-reader` and unmodified `age`/
      `age-plugin-yubikey`, round-tripping real plaintext --
      `hardware-double/reader/age-decrypt.exp` (the script this gap was found with) is a
      starting point, not a from-scratch job
- [ ] Confirm whether closing this actually unblocks a real `plan` acceptance claim, or is
      pure completeness -- named explicitly either way, not assumed
