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
whose guardrails are the decision rather than a caveat on it.

> [!CAUTION]
> This code lives only under `hardware-double/` and is never importable from `src/cryptid/`.
> Its docstring must say plainly that it is not constant-time, is not hardened against any
> side channel, and must never be given real key material. Someone will find an ECDSA
> implementation in this repository; the docstring is what answers them.

# Tasks
- [ ] Pure-Python P-256 point arithmetic and ECDSA signing, no new dependency
      (`pyproject.toml`'s `dependencies = []` stands)
- [ ] GENERATE returns a real `7F 49` public key structure for `eccp256`
- [ ] Certificate objects stored and retrievable, so `age-plugin-yubikey`'s discovery scan
      finds what `ykman piv certificates generate` wrote
- [ ] The guardrail docstring, in the words ADR-0072 uses
- [ ] Unblocks [[plan/09-hardware-credentials/04-age-on-the-piv-applet]]'s `--pin-policy
      once` item, and `06-the-virtual-reader`'s deferred PIV entry
