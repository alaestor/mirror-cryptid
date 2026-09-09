---
tags:
  - type/plan/task
  - scope/pgp
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/10-the-openpgp-responder-answers-put-data-import]]"
---

Close the OpenPGP responder's GET-DATA-readback gap, flagged by
[[plan/00-archive/07-hardware-simulation/10-the-openpgp-responder-answers-put-data-import]]'s own
`[!NOTE]` rather than fixed there: `hardware-double/responder/openpgp.py` accepted and
discarded the per-slot fingerprint (`C7`-`C9`) and generation-time (`CE`-`D0`) DOs `PUT
DATA` sends after every `GENERATE ASYMMETRIC KEY PAIR`/key import, and never modelled a
readback for them at all. `oct status` and `oct sign` both call `GET DATA` for these
values back before doing anything else and failed outright against the double -- "Failed
to get fingerprints" -- regardless of whether the key arrived via `GENERATE` (task 09) or
`import` (task 10). This blocked real, `oct`-driven (not just mocked-`oct` unit) coverage
of `copy-to-card` end to end, and
[[plan/00-archive/09-hardware-credentials/03-pgp-on-the-openpgp-applet]]'s `proof` and
offline-primary-certification items.

Authorized on the same footing as tasks 09/10's own ADRs
([ADR-0072](../../docs/adr/0072-the-double-implements-p-256-and-never-handles-real-material.md),
[ADR-0074](../../docs/adr/0074-the-double-may-depend-on-a-real-crypto-library.md)) -- no new
guardrail, no new dependency, only a widening of what this responder's existing state
answers back.

**Found empirically, not from the spec section numbers alone** (running real `oct
admin generate` then `oct status`/`oct sign` against the double via
`hardware-double-harness`/`hardware-double-reader`, watching each APDU the unpatched
responder refused in turn):

1. `GET DATA` `00 6E` (Application Related Data) must nest composite `C5` (all three
   fingerprints concatenated, 20 bytes each) and `CD` (all three generation times, 4
   bytes each) DOs, all-zero for a slot with no key landed on it -- `openpgp-card`'s
   `ApplicationRelatedData::fingerprints` parses these out of the same tree Algorithm
   Attributes already is nested in (task 09), never issuing a standalone `GET DATA`
   `C7`-`C9`/`CE`-`D0` of its own. `PUT DATA` on those per-slot tags now stores into new
   `OpenPGPApplet.fingerprints`/`generation_times` dicts (keyed by slot) instead of
   discarding, and `_get_data`'s `00 6E` branch composes `C5`/`CD` back out of them.
2. `GET DATA` `00 65` (Cardholder Related Data) is read unconditionally, ahead of
   Application Related Data, by both `oct status` and `oct sign` -- modelled as a
   permanently-empty constructed DO (no cardholder name is in this double's scope).
3. `GET DATA` `00 5E` (Login Data) and `5F 50` (URL) are read the same way and stay
   permanently empty for the same reason.
4. `GET DATA` `00 7A` (Security Support Template) is read by `oct status` to report
   "Signatures made" -- modelled as a constructed DO around a permanently-zero `93`
   (Digital Signature Counter); no counter is tracked in this double's scope.
5. `GENERATE ASYMMETRIC KEY PAIR` (`INS '47'`) P1 `'81'` ("read public key") -- a
   separate code path from P1 `'80'` (mint a new key), used by `oct sign`/`oct decrypt`
   ahead of `PSO`, unconditionally, to bind the operation to the right public key.
   Refusing it (as the responder did before this task) surfaces as
   `IncorrectParametersCommandDataField` out of `oct sign`, a shape that gave no hint the
   fingerprint/GET-DATA work above was even involved until traced APDU-by-APDU. Returns
   the already-landed slot's public key without generating a new one; requires no PW3
   (reading is not privileged the way minting is). Refuses a slot with no key on it.

# Tasks

- [x] Store `PUT DATA`'s per-slot fingerprint (`C7`-`C9`) and generation-time
      (`CE`-`D0`) values instead of discarding them
- [x] `GET DATA` `00 6E`'s Discretionary Data Objects nests composite `C5`
      (fingerprints) and `CD` (generation times), all-zero for a slot with nothing
      landed on it
- [x] `GET DATA` `00 65` (Cardholder Related Data) answers `SW_OK` with an empty
      constructed DO
- [x] `GET DATA` `00 5E` (Login Data) and `5F 50` (URL) answer `SW_OK` with empty bodies
- [x] `GET DATA` `00 7A` (Security Support Template) answers a zero Digital Signature
      Counter (`93`)
- [x] `GENERATE ASYMMETRIC KEY PAIR` P1 `'81'` reads an already-landed slot's public key
      back without minting, refuses an empty slot, requires no PW3
- [x] Docstring bullets updated (module docstring's GET DATA/PUT DATA bullets, and
      `_TAG_METADATA`'s own comment) rather than left describing the pre-task behaviour
- [x] Unit tests for every readback tag above and the P1 `'81'` path
- [x] Real end-to-end check, empirically, through `hardware-double-harness`/
      `hardware-double-reader` and real (unpatched) `oct`: `oct admin generate --output`
      then `oct status` (reports the sig key's real fingerprint, not "[unset]") then
      `oct sign detached` -- confirmed working, and the resulting detached signature
      verified with real `gpg --verify` against the certificate `oct admin generate`
      produced ("Good signature from ...").
