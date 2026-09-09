---
tags:
  - type/plan/task
  - scope/core
  - scope/pgp
  - scope/age
  - scope/ssh
status: done
blocked-by:
  - "[[plan/00-archive/09-hardware-credentials/03-pgp-on-the-openpgp-applet]]"
  - "[[plan/00-archive/09-hardware-credentials/04-age-on-the-piv-applet]]"
  - "[[plan/00-archive/09-hardware-credentials/05-ssh-on-the-fido2-applet]]"
---

`recover` for material that lives on a token, across all three plugins.

Kept as its own task rather than a checklist item in each of the three, because it is the
one most likely to be quietly skipped and
[ADR-0032](../../docs/adr/0032-recover-is-a-mandatory-plugin-verb.md) made `recover`
mandatory precisely because an omission there is invisible until it matters.

Three cases, and a hardware credential's `recover` has to answer all of them:

1. **Token in hand.** The stub, the tool, the command, and where the PIN is -- pointing at
   the per-applet device secret, not at the operator-facing `secrets.env`, which cryptid
   never reads back
   ([ADR-0058](../../docs/adr/0058-the-secrets-file-is-operator-facing-and-cryptid-never-reads-it-back.md)).
2. **Token gone, break-glass exists.** The paired vault credential and the command to use it
   instead. This is what `meta.recovery` exists for: a group's membership is undirected and
   cannot say which of two is the fallback.
3. **Token gone, no break-glass.** For a PGP signing subkey this is correct and final.

> [!IMPORTANT]
> Case 3 is emitted as a **positive instruction**, not an omission: "not recoverable -- by
> design", naming the replacement path. `protocol.md`'s backup rule already says a lost
> signing key is replaced rather than restored, so a `RECOVERY.md` that went quiet about the
> card subkeys would be hiding a deliberate decision at exactly the moment it matters. This
> is the case that tests whether
> [ADR-0017](../../docs/adr/0017-recovery-invariant-binds-instructions-not-toolchain-availability.md)'s
> framing survives contact with hardware.

# Tasks
- [x] A step per artifact a landing owns, from each of the three plugins -- `landing_recover`
      landed in all three (`plugin_pgp.landing`/`plugin_age.landing`/`plugin_ssh.landing`),
      dispatched from each plugin's `recover` verb on `target["kind"] == "landings"`, which
      answered generically (and wrongly) before this
- [x] Case 3 as an explicit "not recoverable -- by design" step naming the replacement path
      -- `plugin_pgp.landing.landing_recover`'s certification primary, when it names no
      `meta.recovery` pair
- [x] `ssh`: a non-discoverable landing's instructions must say the stub is the only copy of
      the credential handle, and that losing it is terminal
- [x] `age`: note that the identity is rediscoverable by scanning the retired slots, so the
      stub is a convenience rather than the only path
- [x] `pgp`: no stub exists; the instruction is `oct` against the card, and the fingerprint
      in the public certificate is what identifies the right slot
- [x] `meta.recovery`, read off the credential (`credential["meta"]["recovery"]`, per
      `docs/schema.md`), named as the break-glass pair's own recovery instructions instead
      of a reconstruction attempt -- wired in all three plugins, previously unread by any
      code path
- [x] Walk the generated `RECOVERY.md` by hand against a real token, the way the 2026-08-25
      walkthrough was done -- done against
      [[plan/00-archive/07-hardware-simulation/04-the-isolation-harness|the hardware double]] rather
      than idle hope of a physical one turning up: `plugins.call("apply", ...)` for real
      against `double` for both `age-landing.json` and `pgp-landing.json`
      (`tests/conformance/`), then `plugins.steps` for the rendered `recover` prose, then
      every command those steps print typed verbatim (`age-plugin-yubikey --identity
      --slot 1`, `age -d -i`, `oct status`, `oct pubkey`, `oct sign`) inside the same
      `hardware-double-harness`/`hardware-double-reader` session `apply` ran in -- a
      separate session sees an empty card, since the double's state does not survive past
      its own process. All five ran clean: the age identity re-derived byte-for-byte
      matches `apply`'s `observed.recipient`, round-trip decryption recovers the plaintext,
      and `oct pubkey`/`oct sign` produce a valid certificate and detached signature off
      the live card, PIN-prompted exactly as the steps' prose says. `ssh` stays uncovered,
      per [[plan/00-archive/09-hardware-credentials/05-ssh-on-the-fido2-applet]]: no virtual CTAP2
      authenticator exists (ADR-0052), so its case-1 walkthrough remains gated on physical
      hardware.
