---
tags:
  - type/plan/task
  - scope/age
status: todo
blocked-by:
  - "[[plan/09-hardware-credentials/02-landings-in-schema-and-core]]"
---

An age identity on the PIV applet via `age-plugin-yubikey`, and the break-glass pairing
`protocol.md` has required since the beginning.

`age-plugin-yubikey` uses PIV's twenty **retired** slots (82-95) and discovers identities by
scanning them for P-256 keys -- which is why it interoperates with keys it did not create,
and why the slot is a real choice the operator declares with no default. Its stub is the
`AGE-PLUGIN-YUBIKEY-1...` identity, stored `secret`-class in the vault per ADR-0067.

> [!CAUTION]
> The scan is also the hazard. A landing writes one retired slot and destroys whatever was
> there, on an applet cryptid may not provision at all
> ([ADR-0054](../../docs/adr/0054-applet-provisioning-is-declared-by-presence.md)'s
> employer-issued-PIV case). Report the step destructive at slot granularity so core can
> annotate it.

> [!CAUTION]
> **`age-plugin-yubikey --generate` (0.5.1, the pinned version) is interactive with no
> escape hatch — confirmed against its own source
> (`nixpkgs#age-plugin-yubikey.src`), not `--help`, which does not mention this at all.**
> `--generate`'s own code path (`src/main.rs`'s `generate`) calls `key::manage` before
> touching the slot, and `manage` (`src/key.rs`) unconditionally opens a `dialoguer::Password`
> prompt for the PIV PIN — there is no flag, environment variable, or stdin protocol that
> supplies it instead, unlike every other tool this segment drives (`oct`'s fd-path pair,
> `ykman`'s stdin lines). Worse than merely interactive: `manage` *mutates* PIV management-key
> state as a side effect cryptid did not ask for — if the entered PIN is still the factory
> default (`123456`) it walks the operator through a PUK-authenticated PIN change, and either
> way it migrates the management key to YubiKey's "PIN-protected" mode
> (`MgmKey::set_protected`) the first time, authenticating with the default management key if
> that migration has not already happened. None of this is expressible through the fd/stdin
> mechanisms `plugin_yubikey.provision` already uses for PIV's `pin`/`puk`/`management-key`
> device secrets, and driving it through a PTY would be exactly the `expect`-shaped workaround
> `plugin_pgp/__init__.py`'s module docstring already rules out for this codebase ("No
> `expect`, anywhere"). This needs resolving — a newer `age-plugin-yubikey` release with a
> non-interactive path, a cryptid-side justification for a narrow PTY exception, or a design
> that accepts the tool's own interactive management-key migration as part of provisioning
> the PIV applet in the first place (`plugin_yubikey.provision` already knows the PIV
> defaults) — before `apply` can be written; not attempted this pass. `--list`/`--list-all`
> (`src/main.rs`'s `list`) are unaffected: read-only, no `key::manage` call, so `probe` is not
> blocked by this even though `apply` is. The read-only paths do print `#   PIN policy:
> Always/Once/Never (...)` and `# Touch policy: Always/Cached/Never (...)` comment lines per
> slot (`i18n/en-US/age_plugin_yubikey.ftl`'s `yubikey-metadata`), confirmed from the same
> source, which is what `probe`'s drift detection would parse once `apply` unblocks it.

This task carries the segment's oldest live bug. The operator's existing break-glass key is
post-quantum against a conventional resident key, and age's stanza labels mean it refuses to
encrypt to the pair at all rather than producing ciphertext nobody can open. The
`mutually-encryptable` group proof is what finally names it, and the acceptance test is that
the failure is **diagnosable** -- naming both members and the labels that clashed -- rather
than an opaque tool error.

> [!NOTE]
> Unblocks a deferred item in [[plan/07-hardware-simulation/06-the-virtual-reader]]: the PIV
> applet driven by `age-plugin-yubikey`. Check it off there once this lands.

> [!NOTE]
> [[plan/09-hardware-credentials/02-landings-in-schema-and-core]]'s invocation-ordering
> item has since landed (`ordering.by_applet`) -- the `--pin-policy once` item below can
> assume it exists. What that task's checklist left to confirm *here* is that a real
> device-side cache actually behaves the way ADR-0068 predicts once `age-plugin-yubikey`
> is a real call this task makes, not core scheduling logic.

# Tasks
- [x] Publish `generate-on-card` in the age schema module; PIV cannot import, so there is no
      second recipe
- [x] Landing `config`: `slot` (mandatory, one of 82-95), `pinPolicy`, `touchPolicy`
- [ ] `apply`: `age-plugin-yubikey --generate` with serial, slot, and policies from the
      landing; the identity stub committed as a `secret`-class artifact
- [ ] `probe`: the landed identity against the credential's current generation, and observed
      policy drift as a `Finding`
- [ ] The break-glass credential and the `mutually-encryptable` group over the pair, with
      the proof's failure message naming both members and the clashing stanza labels
- [ ] `--pin-policy once` interacts with core's (device, applet) ordering -- confirm the
      cache survives a same-applet batch and that the fallback engages when it cannot
- [ ] Through the conformance harness
