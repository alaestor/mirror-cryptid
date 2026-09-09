---
tags:
  - type/plan/task
  - scope/age
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/13-the-piv-responder-implements-ecdh-key-agreement]]"
---

Close a third GENERAL AUTHENTICATE-adjacent gap in `hardware-double/responder/piv.py`,
distinct from 12's PIN gate and 13's ECDH shape: PIV's proprietary **SET MANAGEMENT KEY**
instruction (`yubikit.piv.PivSession.set_management_key`, INS `'FF'`) is not modelled at
all -- `PIVApplet.handle` has no branch for it, so it falls through to
`SW_INS_NOT_SUPPORTED`. This is not a real card's own SP 800-73-4 management-key change
path (that stays the '9B' mutual-authentication handshake `_general_authenticate` already
answers, itself just the *authenticate-with* half); SET MANAGEMENT KEY is the separate
*write-a-new-one* half, needed only by tools that migrate a card off the default triple-DES
management key onto a PIN-protected or per-touch-policy one.

**Found empirically, not by inspection**, confirming
[[plan/00-archive/07-hardware-simulation/13-the-piv-responder-implements-ecdh-key-agreement]]'s own
end-to-end checklist item against unmodified `age-plugin-yubikey`: `age-plugin-yubikey
--generate` (the tool's own wizard for minting a landed identity, distinct from the already
-modelled `ykman piv keys generate`/`certificates generate` pair) drives the card through a
PIN/PUK change and then a management-key migration as part of one generate run --
`age-plugin-yubikey`'s own transcript names it plainly ("We'll migrate it to a PIN-protected
management key"), and the double answers with a generic `SW=6A80`/"generic error" once that
step runs, since nothing implements it.

A second, unrelated finding from the same session, worth folding in here rather than filing
separately since it blocks the same end-to-end check for the same reason (a landed identity
`age -d` can decrypt against): `age-plugin-yubikey --identity` (the command that prints the
`AGE-PLUGIN-YUBIKEY-1...` identity string `age -d -i` needs) requires the landed
certificate to carry a proprietary X.509 extension, OID `1.3.6.1.4.1.41482.3.8` -- two bytes,
DER-encoded, PIN policy then touch policy -- recording the same policy `_TAG_PIN_POLICY`
already carries at the APDU layer, but read back from the certificate object instead
(confirmed against a third party's own reverse-engineering of `age-plugin-yubikey`'s source,
cross-checked against Yubico's own PIV attestation docs' identical OID/encoding, not
`age-plugin-yubikey --help`, which has nothing on cert internals). `ykman piv certificates
generate` (already modelled, task 10) has no flag to add it -- only `age-plugin-yubikey
--generate`'s own self-signed certificate carries it, which is exactly why this task's own
SET MANAGEMENT KEY gap is on the only path that could produce one through the double.
`--list-all` (a *recipient*-only listing) does not need this extension and already works
through the double today, confirmed this session -- only `--identity` (needed for decrypt)
does.

**Why it matters:** without this, `age-plugin-yubikey --generate` cannot complete against
the double at all, and `age-plugin-yubikey --identity` cannot recognise a landed key
regardless -- so no real, fully-unmodified `age-plugin-yubikey --generate` /
`age -r` / `age -d` round trip can run through the double, only the
`ykman piv keys generate` + `age -r` half
[[plan/00-archive/07-hardware-simulation/13-the-piv-responder-implements-ecdh-key-agreement]] already
confirmed. Unclear yet, same as 13's own last item, whether any existing `plan` acceptance
claim actually needs this -- worth confirming before scoping the implementation, not
assumed.

# Tasks
- [x] Confirm the exact SET MANAGEMENT KEY request shape (`yubikit.piv.PivSession.
      set_management_key`'s own source, not `--help`) -- P1/P2, the algorithm/touch-policy
      tags it carries, and whether it is gated on `management_key_authenticated` the same
      way PUT DATA and GENERATE already are. Confirmed directly (`nix develop -c python3`):
      INS `'FF'`, P1 always `'FF'`, P2 `'FF'` (no touch) or `'FE'` (touch), data `<key type
      byte> 9B <len> <key>` (`SLOT_CARD_MANAGEMENT` reused as the inner tag, same value as
      `_KEY_REF_MGMT`'s own `0x9B`). Only TDES (`'03'`, 24 bytes) is validated -- the only
      type this double's default key or either real caller (`ykman`,
      `age-plugin-yubikey`) uses; AES variants exist on real >=5.4.0 hardware but nothing
      here exercises them. Gated on `management_key_authenticated`, the same way PUT
      DATA/GENERATE already are -- writing a new management key is no less a
      card-administration action.
- [x] Implement it in `PIVApplet.handle`, storing the new key the same way
      `management_key` already is. `_set_management_key` added; touch policy (P2) is
      accepted but not otherwise modelled, since nothing here can simulate a physical
      touch (same stance `_generate_asymmetric_key_pair` already takes). Five new unit
      tests (`PIVSetManagementKey`) cover the gate, the length/type validation, both P2
      values, and that the new key actually authenticates afterwards while the old one no
      longer does.
- [x] Confirm the `1.3.6.1.4.1.41482.3.8` extension's exact DER encoding against
      `age-plugin-yubikey`'s own source before writing anything that parses or expects it
      -- turned out unnecessary to chase further: as anticipated, this task never needed
      to *write* the extension itself, only for the double's existing GET DATA/PUT DATA
      object storage to round-trip it opaquely, which the real end-to-end check below
      confirms it does (`age-plugin-yubikey --identity` reads a certificate the double
      only ever stored and returned unparsed).
- [x] A real end-to-end check: `age-plugin-yubikey --generate` completing against the
      double, followed by `age-plugin-yubikey --identity` recognising the landed key,
      followed by the full `age -r`/`age -d` round trip
      [[plan/00-archive/07-hardware-simulation/13-the-piv-responder-implements-ecdh-key-agreement]]
      already drove halfway. Driven this session with a new multi-prompt `expect` script
      (built ad hoc, not committed -- same posture as `hardware-double/reader/
      age-decrypt.exp`'s own precedent, a manual driver rather than a `nix` check): PIN
      entry, current-PUK entry, then a single new-PIN/PUK pair (`age-plugin-yubikey`'s own
      wizard rejects the new value if it equals the default, but does *not* prompt
      separately for PIN vs PUK -- one `Choose a new PIN/PUK:`/`Repeat the PIN/PUK:` pair
      sets both at once, found empirically, contradicting the previous session's
      unconfirmed four-prompt guess). `--generate` completed, migrating the management key
      via this task's own new instruction; `--identity` then read back a real
      `AGE-PLUGIN-YUBIKEY-1...` string; `age -r`/`age -d` round-tripped real plaintext
      (`hello-through-the-double`) through the landed key end to end, decrypted content
      confirmed byte-for-byte. One harness-shaped gotcha found doing this: each
      `hardware-double-harness` invocation is its own isolation namespace and its own
      `Card()` (`reader/self-test.sh`'s own docstring already says so) -- the whole
      sequence has to run as one `expect` script inside a single harness call, not several
      separate ones, or the generated key does not survive between steps.
- [x] Confirm whether closing this actually unblocks a real `plan` acceptance claim, or is
      pure completeness -- named explicitly either way, not assumed, same question 13 left
      open. Same answer as 13's own: **completeness, not an acceptance-claim unblock**.
      Task 04 (age-on-PIV)'s own checklist is fully checked off already and never named a
      real unmodified-tool `age -r`/`age -d` round trip as one of its criteria (its
      `--pin-policy once` item stops at discovery/read, confirmed by re-reading it this
      session) -- no other surveyed task file names it either. This closes the gap 13
      filed and confirms the round trip a real deployment would actually run, but nothing
      in `plan/` was blocked on it.
