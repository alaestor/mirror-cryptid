---
tags:
  - type/plan/task
  - scope/pgp
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/09-the-openpgp-responder-generates-real-keys]]"
---

Close the OpenPGP responder's import gap: `hardware-double/responder/openpgp.py` models
GENERATE ASYMMETRIC KEY PAIR (`INS '47'`) but has no `PUT DATA` (`INS 'DB'`) key-import
path, so `oct admin import` -- and with it `copy-to-card`
([[plan/00-archive/09-hardware-credentials/03-pgp-on-the-openpgp-applet]]) -- cannot be exercised
against `hardware-double-reader-self-test` or any double-backed integration test, only
unit-tested against a mocked `oct`. Flagged during that task's own handoff rather than
built unasked; picked up here as its own task, the same gap-shape
[[plan/00-archive/07-hardware-simulation/08-the-piv-responder-generates-keys]] closed for GENERATE.

Authorized on the same footing as `09`'s own ADRs:
[ADR-0072](../../docs/adr/0072-the-double-implements-p-256-and-never-handles-real-material.md)'s
guardrails (never importable from `src/cryptid/`, keys live only as long as one test) are
the decision, not a caveat on it; [ADR-0074](../../docs/adr/0074-the-double-may-depend-on-a-real-crypto-library.md)
already lifted "no new dependency" for the double specifically -- `cryptography` is already
a dependency of this responder for GENERATE.

**The shape, already derived from source reading (`openpgp-card`'s `keys.rs`,
`openpgp-card-tools`' `admin.rs`), not re-derived here:**

- `INS == 0xDB`, `P1 == 0x3F`, `P2 == 0xFF` in `OpenPGPApplet.handle()`.
- Parse the Extended Header List (tag `4D`, constructed TLV): one Control Reference Template
  tag (`B6` sig / `B8` dec / `A4` aut) selecting the slot, then `7F48` ("Cardholder Private
  Key Template", constructed) describing the lengths of each component that follows, then
  `5F48` holding those components' raw bytes concatenated in the order `7F48` declared them.
- ECC only, matching GENERATE's own scope (`rsa4096` stays out, same deferral `09` made): the
  private scalar sits under component tag `92` inside `7F48`/`5F48`.
- `import_format` is `None` here -- `oct` only asks for a public key (tag `99`) when
  `algorithm_information_cached()` reports one (tag `FA`), which this responder does not
  model (`09`'s own scope), so no `99` component ever appears on this path; the responder
  should refuse or ignore a `99` component rather than require one.
- Requires PW3 (Admin PIN) verified -- reuse `_put_data`'s existing algorithm-attribute
  guard rather than a new one.
- Store into `private_keys[slot]` and set `subkeys[slot] = True`, matching GENERATE's own
  bookkeeping exactly, so `oct status`/`GET DATA` see an imported key the same way they see
  a minted one.
- New docstring bullet at the top of `hardware-double/responder/openpgp.py`, same style as
  the existing GENERATE/PUT DATA bullets, citing OpenPGP Smart Card Application 3.4.1
  §4.4.3.12 ("Private Key Template").

> [!CAUTION]
> This code lives only under `hardware-double/`, never importable from `src/cryptid/`. The
> private scalar this responder accepts on this path is real key material handed to it by
> whatever test drives it -- ADR-0072's guardrail is that the double never *originates*
> real material of its own on `rsa4096`/beyond-P-256 shapes, not that it may never hold key
> bytes a test supplied; the existing GENERATE path already holds real curve25519 material
> the same way, so this changes no guardrail, only which side minted the private key.

# Tasks
- [x] Parse the Extended Header List (`4D`/`7F48`/`5F48`) out of a `PUT DATA` (`DB 3F FF`)
      APDU's body, and reject anything that isn't shaped that way
- [x] Extract the private scalar (component tag `92`) and the CRT tag selecting sig/dec/aut,
      refusing an unrecognised CRT tag or a missing `92` component
- [x] Require PW3 verified before accepting an import, same guard `_put_data` already uses
- [x] Construct the right key type from the raw scalar (`Ed25519PrivateKey` for sig/aut,
      `X25519PrivateKey` for dec, matching GENERATE's own per-slot algorithm split) and
      store it into `private_keys[slot]`, `subkeys[slot] = True`
- [x] Ignore a `99` (public key) component if present rather than requiring or validating
      one, since this responder never asks for it (`import_format` stays `None`)
- [x] Docstring bullet at the top of the file, citing spec §4.4.3.12
- [x] A real end-to-end check: `oct admin import` against the extended double, empirically,
      through `hardware-double-harness`/`hardware-double-reader`, real (unpatched) `oct`,
      and a key `sq` actually minted -- confirmed working: `oct admin import --dec-fp
      <fp>`/`--sig-fp <fp>` both report "Uploading ... key" and exit `0` against the
      double. **Narrower than first written**, empirically: `oct status` and `oct sign`
      (unlike the direct-APDU `PSO: COMPUTE DIGITAL SIGNATURE` this file's own unit tests
      drive) both call GET DATA for the per-slot fingerprint DOs (`C7`-`C9`) *back*, which
      this responder accepts and discards on PUT but never modelled a GET readback for at
      all -- `oct status`/`oct sign` fail against the double with "Failed to get
      fingerprints", not something this task introduced, since it's exactly as absent
      after a `GENERATE` as after an `import`. `gpg --check-sigs` was never reachable
      either, for the same reason. The claim actually available and checked here instead:
      the import command itself succeeds through unmodified `oct` against the double, and
      the imported key is cryptographically real (`test_the_imported_key_actually_signs`
      drives the responder's own `PSO: COMPUTE DIGITAL SIGNATURE` directly and verifies
      the signature against the key that went in) -- the same standard `09` held GENERATE
      to, since `09` faced an identical real-`oct`-command ceiling and settled for exactly
      this combination.

> [!NOTE]
> Surfaced, not fixed here (out of scope: this task is the import path, not GET DATA):
> **GET DATA never answers back the fingerprint/generation-time DOs (`C7`-`C9`/`CE`-`D0`)
> it accepts and discards on PUT**, so any real `oct` verb beyond a directly-driven APDU
> that reads them back first -- `oct status`, `oct sign`, `oct decrypt`, almost certainly
> `oct admin generate --output`'s own later steps too -- fails against the double with
> "Failed to get fingerprints", regardless of whether the key arrived via `GENERATE` or
> this task's `import`. This blocks real, `oct`-driven coverage of
> [[plan/00-archive/09-hardware-credentials/03-pgp-on-the-openpgp-applet]]'s `proof` and offline-
> primary certification work, and of `copy-to-card` end to end.
>
> **Closed** by
> [[plan/00-archive/07-hardware-simulation/11-the-openpgp-responder-answers-get-data-readback]].
