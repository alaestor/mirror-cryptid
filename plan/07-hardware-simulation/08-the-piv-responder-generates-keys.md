---
tags:
  - type/plan/task
  - scope/yubikey
status: todo
---

Close the PIV responder's GENERATE gap:
`hardware-double/responder/piv.py` answers with an empty `7F 49 00` and stores no
certificate object, so nothing that actually generates a PIV key can be exercised against the
double. That strands `age`'s landing and its `--pin-policy once` behaviour with no simulated
coverage at all.

Authorized under
[ADR-0072](../../docs/adr/0072-the-double-implements-p-256-and-never-handles-real-material.md),
whose guardrails are the decision rather than a caveat on it --
[ADR-0074](../../docs/adr/0074-the-double-may-depend-on-a-real-crypto-library.md) later
lifted the "no new dependency" half specifically, but the rest of ADR-0072 still stands.

> [!CAUTION]
> This code lives only under `hardware-double/` and is never importable from `src/cryptid/`.
> Its docstring must say plainly that the keys it produces belong to a simulated card that
> exists for the length of one test, and must never be given real key material. Someone will
> find real key generation in this repository; the docstring is what answers them.

# Tasks
- [ ] P-256 key generation and ECDSA signing via `cryptography`
      (`python3Packages.cryptography`, ADR-0074) -- not hand-rolled arithmetic
- [ ] GENERATE returns a real `7F 49` public key structure for `eccp256`
- [ ] Certificate objects stored and retrievable, so `age-plugin-yubikey`'s discovery scan
      finds what `ykman piv certificates generate` wrote
- [ ] The guardrail docstring, in the words ADR-0072 uses
- [ ] Unblocks [[plan/09-hardware-credentials/04-age-on-the-piv-applet]]'s `--pin-policy
      once` item, and `06-the-virtual-reader`'s deferred PIV entry
