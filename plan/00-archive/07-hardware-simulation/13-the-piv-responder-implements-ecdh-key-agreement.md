---
tags:
  - type/plan/task
  - scope/age
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/12-the-piv-responder-gates-signing-on-pin-verification]]"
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
[[plan/00-archive/07-hardware-simulation/12-the-piv-responder-gates-signing-on-pin-verification]]'s own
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
- [x] Confirm the exact ECDH request/response shape `yubikit.piv.PivSession.calculate_secret`
      sends (P1/P2, the request's own tag -- Appendix A.2's `'85'`/response-data-tag shape
      per SP 800-73-4, not `_sign`'s `'81'`-tagged digest), against `yubikit`'s own source --
      confirmed directly against `yubikit.piv.PivSession._use_private_key`/
      `calculate_secret`'s own source (`nix develop -c python3`, not `--help`, which has
      nothing on wire shapes): the request is
      `7C <len> 82 00 85 <len> <peer public-key point>` (`TAG_DYN_AUTH` '7C',
      `TAG_AUTH_RESPONSE` '82' empty placeholder -- same as `_sign`'s own request -- then
      `TAG_AUTH_EXPONENTIATION` '85' carrying the peer's uncompressed point, not `_sign`'s
      `TAG_AUTH_CHALLENGE` '81' carrying a digest); the response mirrors it,
      `7C <len> 82 <len> <shared secret>` -- the raw ECDH x-coordinate, not a KDF-derived
      key, since `age-plugin-yubikey` does the HKDF step client-side.
- [x] Implement it in `PIVApplet._general_authenticate`'s ECCP256 branch, alongside (not
      replacing) `_sign` -- real ECDH via `cryptography`'s `ec.ECDH()`
      (`private_key.exchange`), per ADR-0074's real-crypto-library permission -- done,
      `_key_agree`, dispatched by `_is_key_agreement_request` reading the request's own
      inner tag ('85' vs '81') rather than adding a new P1/P2, since both shapes share
      GENERAL AUTHENTICATE's ECCP256 P1 and only differ in that one byte.
- [x] Gate it on `pin_verified`/the slot's `pin_policies`, the same way 12 gated `_sign` --
      done, identical policy read and cache-clearing as `_sign`'s own gate.
      `tests.test_hardware_double_responder.PIVKeyAgreement` covers the default-policy
      refusal, the `NEVER`-policy bypass, and -- the actual key-agreement claim, not just a
      shape check -- that the card's own `exchange()` (its private key against the peer's
      public key) equals the peer's own `exchange()` (the peer's private key against the
      card's public key), the ECDH symmetry a shape-only test could not catch a broken
      exchange under. 60/60 responder unit tests pass.
- [x] A real end-to-end check: `age -r <recipient>` then `age -d` through
      `hardware-double-harness`/`hardware-double-reader` and unmodified `age`/
      `age-plugin-yubikey`, round-tripping real plaintext -- **partially confirmed, blocked
      short of a full round trip by two further gaps, filed rather than fixed (see below)
      instead of scope-creeping this task into implementing them.** `ykman piv keys
      generate -a eccp256`/`certificates generate` (both already modelled, task 08/10) mint
      a real landed key and self-signed cert through the double; `age-plugin-yubikey
      --list-all` then reads it back as a real, well-formed `age1yubikey1...` recipient
      string -- `age -r <that recipient>` encrypts real plaintext against it with no
      involvement from this responder at all (recipient-side `age` never touches the card).
      Decrypting that ciphertext through the double needs an `age-plugin-yubikey --identity`
      string, which needs `age-plugin-yubikey --generate` (not a plain
      `ykman ... certificates generate`) to have minted the certificate in the first place --
      blocked on
      [[plan/00-archive/07-hardware-simulation/14-the-piv-responder-implements-set-management-key]]
      below, unrelated to ECDH itself. The ECDH implementation's own correctness is
      confirmed the way described in the task above this one instead: directly, and
      symmetrically, against `cryptography`'s own `ECDH()`, not merely by getting a real
      `age -d` to exit zero.
- [x] Confirm whether closing this actually unblocks a real `plan` acceptance claim, or is
      pure completeness -- named explicitly either way, not assumed. **Completeness, not
      yet an acceptance-claim unblock**: no task file surveyed this session names "a real
      `age -d` round trip through the double" as a checked acceptance criterion (task 09's
      own `--pin-policy once` item, the nearest candidate, stops at discovery/read, per its
      own text quoted above) -- closing this task removes the *responder's* half of the gap
      (the ECDH operation itself, now real and unit-tested), but the full unmodified-tool
      round trip stays blocked on
      [[plan/00-archive/07-hardware-simulation/14-the-piv-responder-implements-set-management-key]],
      a separate, newly-filed task, not this one's to also close.
