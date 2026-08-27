---
tags:
  - type/plan/task
  - scope/yubikey
status: todo
blocked-by:
  - "[[plan/08-yubikey-device-and-provisioning/02-reconcile-the-docs]]"
---

Build the `yubikey` device plugin: the schema module, the provisioning path, the device
secrets, and the materialization. The design is settled -- ADR-0054 through ADR-0059 -- so
this task implements rather than decides.

Prefer the applet-standard tool wherever it can do the job; `ykman` is reserved for retry
counters, `config usb`/`config nfc`, `piv reset`, `fido reset`, serial, and attestation. See
`docs/tooling.md`'s Yubico boundary.

> [!CAUTION]
> Persist a minted secret **before** applying it to the token (ADR-0056). The recoverable
> failure is a secret cryptid holds that the token has not accepted; the reverse is
> unrecoverable, and the ordering is the only thing preventing it.

> [!NOTE]
> Unblocks a deferred item in [[plan/07-hardware-simulation/02-the-recording-stand-ins]]:
> the provisioning claims the tier-one stand-ins exist to prove. Check it off there once
> this lands.

# Tasks
- [ ] Schema module: `devices.<name>.provision.<applet>`, policy fields, `pins.<name>`
      producers, and every refusal `docs/schema.md` names
- [ ] Producers: `prompt` and argv `command`, stdout read from a pipe, validated against the
      plugin-published constraint before use
- [ ] Verify against the pinned `ykman` whether `openpgp access set-retries` resets PINs as
      a side effect, and correct ADR-0056's example if it does not
- [ ] `describe`/`plan`/`apply`/`probe`/`export`/`recover`/`proof` for a device target
- [x] `plan` distinguishes a reset step from a rotation step and never mixes them
      (`plugin_yubikey/verbs.py`'s `_is_rotation`, ADR-0056)
- [x] Core annotates a reset with the credential names that declared the device
      (`endangered.py`, joined applet-scoped against each credential plugin's `describe`;
      empty until a credential plugin lands on hardware in segment 09, ADR-0062)
- [ ] Per-applet device-secret artifacts, and the derived per-device materialization with
      its exposure warning in its own header
- [ ] `recover` rendered from the artifacts, documenting the materialized file's existence
      without depending on it
