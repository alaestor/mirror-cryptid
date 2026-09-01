---
tags:
  - type/plan/task
  - scope/age
status: todo
blocked-by:
  - "[[plan/07-hardware-simulation/13-the-piv-responder-implements-ecdh-key-agreement]]"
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
[[plan/07-hardware-simulation/13-the-piv-responder-implements-ecdh-key-agreement]]'s own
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
[[plan/07-hardware-simulation/13-the-piv-responder-implements-ecdh-key-agreement]] already
confirmed. Unclear yet, same as 13's own last item, whether any existing `plan` acceptance
claim actually needs this -- worth confirming before scoping the implementation, not
assumed.

# Tasks
- [ ] Confirm the exact SET MANAGEMENT KEY request shape (`yubikit.piv.PivSession.
      set_management_key`'s own source, not `--help`) -- P1/P2, the algorithm/touch-policy
      tags it carries, and whether it is gated on `management_key_authenticated` the same
      way PUT DATA and GENERATE already are
- [ ] Implement it in `PIVApplet.handle`, storing the new key the same way
      `management_key` already is
- [ ] Confirm the `1.3.6.1.4.1.41482.3.8` extension's exact DER encoding against
      `age-plugin-yubikey`'s own source (not a third party's reconstruction of it, which is
      as far as this task's own filing went) before writing anything that parses or expects
      it -- this task does not itself need to *write* the extension (that stays
      `age-plugin-yubikey --generate`'s own job, once SET MANAGEMENT KEY unblocks it), only
      to confirm the double's existing GET DATA/PUT DATA object storage round-trips it
      opaquely, the same way it already round-trips any other certificate
- [ ] A real end-to-end check: `age-plugin-yubikey --generate` completing against the
      double, followed by `age-plugin-yubikey --identity` recognising the landed key,
      followed by the full `age -r`/`age -d` round trip
      [[plan/07-hardware-simulation/13-the-piv-responder-implements-ecdh-key-agreement]]
      already drove halfway (`hardware-double/reader/age-decrypt.exp` still the reusable
      PIN-prompt driver)
- [ ] Confirm whether closing this actually unblocks a real `plan` acceptance claim, or is
      pure completeness -- named explicitly either way, not assumed, same question 13 left
      open
