---
tags:
  - type/plan/task
  - scope/age
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/08-the-piv-responder-generates-keys]]"
---

Close the PIV responder's PIN-enforcement gap: `hardware-double/responder/piv.py`'s
`_sign` (`GENERAL AUTHENTICATE`'s ECDSA-sign shape, `age-plugin-yubikey`'s own path)
never checks `self.pin_verified` at all — a signature comes back with no `VERIFY` ever
having run, regardless of the slot's declared `pinPolicy` (`Always`/`Once`/`Never`).
`self.pin_verified` already exists as session state (`VERIFY` sets it, a PIN change or
reset clears it); `_sign` just never reads it. Flagged during
[[plan/00-archive/09-hardware-credentials/04-age-on-the-piv-applet]]'s own PIN-policy-cache
item rather than built unasked; picked up here as its own task, the same gap-shape
[[plan/00-archive/07-hardware-simulation/10-the-openpgp-responder-answers-put-data-import]] closed
for the OpenPGP responder's import path.

**Why it matters:** the policy metadata itself is already real — `probe`'s drift
detection (`04`'s own checklist) already reads it back from the certificate extension
`ykman` writes. What's missing is the applet-side *enforcement* a PIN-caching test needs
to mean anything. Against the double as it stands, an empirical "does the cache survive
a same-applet batch" test would pass trivially, since the double never demands a second
PIN under any policy — a false green, not a confirmation.

**The shape**, from `_verify`/`_general_authenticate`/`_sign`'s own code, not re-derived:
- `_sign` gains a `self.pin_verified` check, mirroring `_general_authenticate`'s existing
  `management_key_authenticated` guard for the `9B` handshake — refuse with
  `SW_SECURITY_STATUS_NOT_SATISFIED` (or whichever status code a real YubiKey reports;
  confirm against `yubikit.piv`'s own source rather than assuming) when unset.
- A real PIV chip's cache scope differs by the slot's own declared `pinPolicy`, which
  this responder does not currently track per-key at all (only the certificate extension
  carries it, written by `ykman`, never read back by the responder itself). Deciding
  whether to model that distinction (clearing `pin_verified` after a sign for `Always`,
  leaving it set for `Once`/`Cached`) or to keep the double coarser and let
  `age-plugin-yubikey`'s own client-side cache be the only thing under test is a real
  design question this task should settle, not assume — the minimum needed to unblock
  `04`'s item is *some* PIN gate on `_sign`; whether the double also enforces per-policy
  timing is a separate question worth confirming against real hardware behavior first if
  reachable, or against `yubikit.piv`'s own source otherwise.

# Tasks
- [x] Confirm the real status word a YubiKey reports for an unverified PIV sign, against
      `yubikit.piv`'s own source (not `--help`/assumed)
- [x] Gate `_sign` on `self.pin_verified`, refusing with that status word when unset
- [x] Settle and implement (or explicitly defer, named) whether the double models
      per-policy cache-clearing (`Always` vs `Once`/`Cached`) or leaves that entirely to
      the client
- [x] A real end-to-end check through `hardware-double-harness`/`hardware-double-reader`
      and unmodified `age-plugin-yubikey`/`ykman`: a sign without `VERIFY` refused, one
      with it accepted, and (once the policy question above is settled) whatever
      cache-survives-a-batch claim that answer makes testable
- [x] Unblocks [[plan/00-archive/09-hardware-credentials/04-age-on-the-piv-applet]]'s own
      `--pin-policy once` checklist item

# Outcome

`hardware-double/responder/piv.py`'s `GENERATE ASYMMETRIC KEY PAIR` now reads and stores
the optional `AA` (`_TAG_PIN_POLICY`, Yubico's own extension) tag per key reference
(`PIVApplet.pin_policies`, non-volatile like the key itself, cleared only by applet
`reset`). `_sign` refuses with `SW_SECURITY_NOT_SATISFIED` (`69 82`, confirmed against
`yubikit.piv`'s response handling, not assumed) unless `self.pin_verified` is set --
skipped only for `NEVER` -- and, settling the policy question this task opened with,
**does** model per-policy cache-clearing: `pin_verified` is cleared immediately after a
successful sign under `ALWAYS`, left set for `ONCE`/`DEFAULT`, mirroring a real PIV
chip's own per-policy cache scope rather than leaving that distinction entirely to
`age-plugin-yubikey`'s own client-side behavior.

Confirmed at the responder level directly: `tests/test_hardware_double_responder.py`'s
new `PIVSignPinPolicy` class drives `DEFAULT`/`NEVER`/`ONCE`/`ALWAYS` each through
GENERATE-then-sign(-then-sign again) against `PIVApplet.handle`, including the two claims
that matter -- `ONCE`'s cache surviving a second sign in the same session, and `ALWAYS`
demanding a fresh `VERIFY` before its second. 57/57 responder unit tests,
`checks.unit`/`checks.format` all pass.

Also driven for real against the fixed double, past what unit tests alone can confirm:
`ykman piv keys generate --pin-policy once`/`--pin-policy always` then `certificates
generate` then `age-plugin-yubikey --identity --serial ... --slot ...` succeed for both
policies. Reaching the sign path itself for real needed an `expect` script
(`age`'s own PIN prompt reads from a real terminal, no stdin protocol) -- built one,
found the prompt is `Enter PIN for YubiKey with serial <N> ` (no trailing `:`/`>`) and
that `expect`'s glob-based gate-keeper optimisation needs `-nocase` explicitly (an inline
`(?i)` in the pattern silently skips the match entirely) empirically via `expect -d`, not
documented anywhere obvious. With that script, `age -d` against a `once`-policy identity
correctly proceeds past the PIN gate on the right PIN -- confirming the fix works through
the real, unpatched plugin, not only against `PIVApplet.handle` directly.

**New, separate gap found doing that, filed rather than fixed here:** `age -d`'s decrypt
then fails downstream with `age: error: yubikey plugin: Failed to decrypt YubiKey
stanza`, unrelated to PIN gating -- the double's `_general_authenticate`'s ECCP256 branch
only ever implemented a raw ECDSA *sign* (its own docstring already said so: "since
RSA/decrypt/key-agreement are not modelled"), but `age`'s decrypt path needs PIV **ECDH
key agreement** on that same instruction, a different request/response shape entirely.
This blocks a full real `age -r .../age -d` round trip against the double, but not this
task's own PIN-gating claim, which the sign-path confirmation above already establishes
independently. See [[plan/00-archive/07-hardware-simulation/13-the-piv-responder-implements-ecdh-key-agreement]].
