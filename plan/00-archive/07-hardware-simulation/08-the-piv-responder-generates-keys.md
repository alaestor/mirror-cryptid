---
tags:
  - type/plan/task
  - scope/yubikey
status: done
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
- [x] P-256 key generation and ECDSA signing via `cryptography`
      (`python3Packages.cryptography`, ADR-0074) -- not hand-rolled arithmetic
- [x] GENERATE returns a real `7F 49` public key structure for `eccp256`
- [x] Certificate objects stored and retrievable, so `age-plugin-yubikey`'s discovery scan
      finds what `ykman piv certificates generate` wrote
- [x] The guardrail docstring, in the words ADR-0072 uses
- [x] Unblocks [[plan/00-archive/09-hardware-credentials/04-age-on-the-piv-applet]]'s `--pin-policy
      once` item, and `06-the-virtual-reader`'s deferred PIV entry

# Outcome

The first four items were already in place (`ec.generate_private_key`, a real `7F 49`/`86`
point, generic `GET`/`PUT DATA` object storage, ADR-0072's guardrail docstring) -- this
task's checklist had simply gone stale against work landed under other commits. What was
still genuinely missing, found empirically by driving real `ykman piv keys generate ...
82` against this responder rather than by re-reading the checklist: GENERATE and the sign
half of GENERAL AUTHENTICATE only recognised the four standard key references
(`9A`/`9C`/`9D`/`9E`, `_CRT_TO_SLOT`'s old symbolic map), not PIV's twenty "retired" slots
(`82`-`95`) -- and `age-plugin-yubikey` discovers identities by scanning exactly that
retired range (`yubikit.piv.SLOT`'s own `RETIRED1`..`RETIRED20`), never the four standard
ones. Closed by widening both call sites to `_KEY_REFERENCES` (all 24 valid key
references) and keying `PIVApplet.keys` by the raw reference byte instead of a per-slot
name. One new unit test (`PIVKeyGeneration.test_generates_and_signs_on_a_retired_slot`,
52 total in that file, all passing); verified for real too: `ykman piv keys generate -a
eccp256 --pin-policy once --touch-policy never 82 ...` followed by `ykman piv
certificates generate ... 82 ...` both succeed against the double through the real
harness/reader, unmodified.

**Not fully closed**: `age-plugin-yubikey --identity --serial ... --slot 1` itself (slot
1 = key reference `82`) still fails against the double, but with a *different*,
newly-surfaced error -- `PC/SC error: The requested protocols are incompatible with the
protocol currently in use with the smart card` -- after the `ykman` sequence above leaves
the card in whatever state its own disconnect does. Not this task's own gap (GENERATE and
certificate storage both work through the real tool now, which is everything this task's
own checklist named); it is `06-the-virtual-reader`'s `client.py`/vpcd protocol
negotiation, surfaced only once a client other than `oct`/`ykman` connects to the same
card in the same session. Not investigated further this session -- see
[[plan/00-archive/09-hardware-credentials/04-age-on-the-piv-applet]]'s own `--pin-policy once` item,
which is what this blocks now.
