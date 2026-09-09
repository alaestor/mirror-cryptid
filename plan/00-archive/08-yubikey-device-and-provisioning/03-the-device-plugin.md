---
tags:
  - type/plan/task
  - scope/yubikey
status: done
blocked-by:
  - "[[plan/00-archive/08-yubikey-device-and-provisioning/02-reconcile-the-docs]]"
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
> Unblocked [[plan/00-archive/07-hardware-simulation/02-the-recording-stand-ins]]'s deferred item:
> the provisioning claims the tier-one stand-ins exist to prove. That task's own checkbox
> was already closed against this package's existing code before this task's checklist was
> reconciled -- see its Outcome.

# Tasks
- [x] Schema module: `devices.<name>.provision.<applet>`, policy fields, `pins.<name>`
      producers, and every refusal `docs/schema.md` names -- `modules/lib/_schema/schema.nix`
- [x] Producers: `prompt` and argv `command`, stdout read from a pipe, validated against the
      plugin-published constraint before use -- `session.py`
- [x] Verify against the pinned `ykman` whether `openpgp access set-retries` resets PINs as
      a side effect, and correct ADR-0056's example if it does not -- verified against the
      installed `ykman 5.9.2` source (`_cli/openpgp.py`'s `set_pin_retries`): it resets
      every PIN only on firmware older than 4.0.0. ADR-0056's own phrasing already hedges
      with "on some firmware," so no correction was needed.
- [x] `describe`/`plan`/`apply`/`probe`/`export`/`recover`/`proof` for a device target --
      every verb answers for both target kinds this plugin owns; `proof` for a device
      secret answers `failed` rather than fabricating a check, and that answer is now
      verified rather than provisional (see below)
- [x] `plan` distinguishes a reset step from a rotation step and never mixes them
      (`plugin_yubikey/verbs.py`'s `_is_rotation`, ADR-0056)
- [x] Core annotates a reset with the credential names that declared the device
      (`endangered.py`, joined applet-scoped against each credential plugin's `describe`;
      empty until a credential plugin lands on hardware in segment 09, ADR-0062)
- [x] Per-applet device-secret artifacts, and the derived per-device materialization with
      its exposure warning in its own header -- `verbs.py` (`materialization_apply`,
      `MATERIALIZATION_HEADER`)
- [x] `recover` rendered from the artifacts, documenting the materialized file's existence
      without depending on it -- `verbs.py`'s `recover`/`materialization_recover`

# Outcome

The plugin was already substantially implemented -- this task's checklist had simply
never been reconciled against the tree, likely because the work landed incrementally
across other sessions without a pass back through this file. This session verified each
remaining claim against the actual code and the pinned CLIs (rather than assuming the
tree matched the checklist) and found only one genuine, permanent gap: `proof` for a
device secret. That gap is not "unimplemented yet" so much as **currently unbuildable
without deciding new hardware behaviour** -- verified against the full `oct`/`ykman`
command trees, neither tool exposes a PIN check that does not also change or spend
something on the token, and inventing a workaround (e.g. `change-pin` with the same value
twice) would be a design decision, not an implementation of one of ADR-0054 through
ADR-0059. It stays `failed`, honestly, per ADR-0043's tri-state -- `not-applicable` would
be a lie for a target this plugin is otherwise fully in scope for. `resolve_identifier`'s
`oct list` card lookup likewise remains unverified against a live card, for lack of one to
test against; it is built against the pinned CLI's documented output shape.

`verbs.py`'s module docstring, `__init__.py`'s module docstring, and `proof`'s own
docstring were
corrected in place to state these findings as verified rather than as open questions, and
their citations of `.claude/handoff.md` -- disposable session scratch, not a durable
record -- were replaced with the verification itself.
