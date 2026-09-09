---
tags:
  - type/plan/task
  - scope/age
status: done
blocked-by:
  - "[[plan/00-archive/09-hardware-credentials/02-landings-in-schema-and-core]]"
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

> [!IMPORTANT]
> **`apply` does not call `age-plugin-yubikey --generate`. It provisions the slot with
> `ykman` and lets the plugin discover the result.** `--generate` (0.5.1, the pinned
> version) is interactive with no escape hatch -- confirmed against its own source
> (`nixpkgs#age-plugin-yubikey.src`), not `--help`, which does not mention this at all.
> `src/main.rs`'s `generate` calls `key::manage` before touching the slot, and `manage`
> (`src/key.rs`) unconditionally opens a `dialoguer::Password` prompt for the PIV PIN; there
> is no flag, environment variable, or stdin protocol that supplies it instead. Worse than
> merely interactive: `manage` *mutates* PIV management-key state cryptid did not ask for --
> a factory-default PIN (`123456`) triggers a PUK-authenticated PIN change, and either way it
> migrates the management key to YubiKey's PIN-protected mode (`MgmKey::set_protected`) the
> first time, authenticating with the default management key to do it. That would take the
> management key out from under [[plan/00-archive/08-yubikey-device-and-provisioning]], which is the
> owner of the device lifecycle.
>
> The escape is that an age identity on PIV is not a proprietary object. `src/builder.rs`'s
> `build` does four things, and only the first is interactive: `key::manage`; a plain
> `piv::generate(slot, EccP256, pin_policy, touch_policy)`; a self-signed certificate over
> the generated key; and printing the stub. Steps two and three are ordinary PIV operations
> `ykman piv keys generate -a eccp256 --pin-policy --touch-policy` and `ykman piv
> certificates generate -s <subject>` perform, taking the PIN and management key as stdin
> lines exactly as `plugin_yubikey.provision` already feeds them (`tool.run_stdin_lines`).
> The key is still generated on-card under the declared policies; nothing is faked and no
> PTY is needed. Discovery is pure inspection: `key::list_slots`/`identify_recipient` accept
> any retired slot whose certificate carries a P-256 SPKI and no *unrecognised critical*
> extension, which is the interoperability the plugin advertises, not an accident.
>
> The stub is likewise derivable rather than device-issued: `key.rs`'s `Stub::to_bytes` is
> `serial` (`u32` LE) `‖ slot byte ‖ sha256(compressed SEC-1 pubkey)[0..4]`, bech32-encoded
> under the `AGE-PLUGIN-YUBIKEY-` HRP and uppercased. `apply` derives it from the public key
> `ykman` returns and cross-checks against the plugin's own `--identity --serial S --slot N`.
> [[plan/00-archive/09-hardware-credentials/06-recover-for-token-resident-material]] inherits this:
> serial, slot, and the slot's public key reconstruct the stub with no device write at all.

> [!CAUTION]
> **Do not impersonate the plugin's own certificate subject.** `util.rs`'s `extract_name`
> treats a subject with `O=age-plugin-yubikey` as "ours" and then reads the PIN and touch
> policies *only* from the `1.3.6.1.4.1.41482.3.8` certificate extension -- which `ykman`
> cannot write, so a spoofed subject would report `unknown` policies forever and blind
> `probe`. A cryptid-owned subject makes the certificate foreign, and `Metadata::extract`
> with `all = true` then reads the policies from a live PIV *attestation*: the device's own
> answer, which is what drift detection actually wants. The cost is a narrower read path --
> foreign certificates are skipped by `--identity` and `--list` with no slot, so `probe` must
> use `--identity --serial S --slot N` (`print_single` passes `all = true`) or `--list-all`.
> Both print `#   PIN policy: Always/Once/Never (...)` and `# Touch policy:
> Always/Cached/Never (...)` per slot (`i18n/en-US/age_plugin_yubikey.ftl`'s
> `yubikey-metadata`), which is the format to parse.
>
> Where attestation is unavailable, `Metadata::extract` yields `None` for both policies and
> the plugin falls back to always requesting a PIN -- safe, but it means policy drift is
> *unobservable*, not absent. `probe` reports that as its own finding rather than as "no
> drift".

This task carries the segment's oldest live bug. The operator's existing break-glass key is
post-quantum against a conventional resident key, and age's stanza labels mean it refuses to
encrypt to the pair at all rather than producing ciphertext nobody can open. The
`mutually-encryptable` group proof is what finally names it, and the acceptance test is that
the failure is **diagnosable** -- naming both members and the labels that clashed -- rather
than an opaque tool error.

> [!NOTE]
> Unblocks a deferred item in [[plan/00-archive/07-hardware-simulation/06-the-virtual-reader]]: the PIV
> applet driven by `age-plugin-yubikey`. Check it off there once this lands -- but note that
> item now needs responder work of its own, since the PIV double answers GENERATE with an
> empty `7F 49 00` and stores no certificate object.

> [!NOTE]
> [[plan/00-archive/09-hardware-credentials/02-landings-in-schema-and-core]]'s invocation-ordering
> item has since landed (`ordering.by_applet`) -- the `--pin-policy once` item below can
> assume it exists. What that task's checklist left to confirm *here* is that a real
> device-side cache actually behaves the way ADR-0068 predicts once `age-plugin-yubikey`
> is a real call this task makes, not core scheduling logic.

> [!NOTE]
> `plugin_age` runs `ykman` itself, through its own thin `tool` module, the way `plugin_pgp`
> runs `oct` for the OpenPGP landing. That is the credential plugin doing its own landing,
> not a reach into `plugin_yubikey`, and it is the direction `plugin_yubikey`'s docstring
> permits: the device plugin still never learns what age is. It does mean the PIV PIN and
> management key arrive here as a device secret the landing declares it needs, and are fed
> to `ykman` as stdin lines (docs/tooling.md#pin-puk-and-management-key-handling).

# Tasks
- [x] Publish `generate-on-card` in the age schema module; PIV cannot import, so there is no
      second recipe
- [x] Landing `config`: `slot` (mandatory, one of 82-95), `pinPolicy`, `touchPolicy`
- [x] `plugin_age.tool`: `ykman` with PIN and management key as stdin lines, invocations
      built rather than run so `plan` can print them (`plugin_yubikey.tool`'s shape)
- [x] `apply`: `ykman piv keys generate -a eccp256` with the landing's slot and policies,
      then `ykman piv certificates generate` with a cryptid-owned subject; the identity stub
      derived from the returned public key, cross-checked against `age-plugin-yubikey
      --identity --serial S --slot N`, and committed as a `secret`-class artifact
- [x] `probe`: the landed identity against the credential's current generation, and observed
      policy drift as a `Finding` -- read through `--identity --slot`/`--list-all`, with
      unavailable attestation reported as its own finding rather than as no drift
- [x] The break-glass credential and the `mutually-encryptable` group over the pair, with
      the proof's failure message naming both members and the clashing stanza labels
- [x] `--pin-policy once` interacts with core's (device, applet) ordering -- confirm the
      cache survives a same-applet batch and that the fallback engages when it cannot.
      Was blocked empirically -- `age-plugin-yubikey` could not reach a key minted on the
      double at all -- but that block is now closed:
      [[plan/00-archive/07-hardware-simulation/08-the-piv-responder-generates-keys]] closed the
      responder's own GENERATE/retired-slot gap, and
      [[plan/00-archive/07-hardware-simulation/06-the-virtual-reader]] closed the `client.py`-own
      PC/SC protocol-negotiation gap right behind it (`ATR` declared T=0 only;
      `age-plugin-yubikey`'s dependency requests T=1 specifically, matching a real
      YubiKey). `ykman piv keys generate`/`certificates generate` then
      `age-plugin-yubikey --identity --serial ... --slot ...`, all three in one harness
      session, now succeed end to end.

      **The `hardware-double/responder/piv.py` blocker this uncovered is fixed.** `_sign`
      (the `GENERAL AUTHENTICATE` sign path `age-plugin-yubikey` calls) never checked
      `self.pin_verified` at all -- a signature came back with no `VERIFY` step ever
      having run, regardless of the slot's declared `pinPolicy`. `GENERATE ASYMMETRIC KEY
      PAIR` now reads and stores the optional `AA` (`_TAG_PIN_POLICY`) tag per key
      reference (`PIVApplet.pin_policies`, non-volatile like the key itself, reset only on
      applet `reset`); `_sign` now refuses with `SW_SECURITY_NOT_SATISFIED` unless
      `pin_verified` is set (skipped only for `NEVER`), and clears `pin_verified`
      immediately after a successful sign under `ALWAYS`, mirroring how a real PIV chip's
      cache scope differs by policy. Confirmed at the responder level, not just reasoned
      out: `tests/test_hardware_double_responder.py`'s new `PIVSignPinPolicy` class drives
      `DEFAULT`/`NEVER`/`ONCE`/`ALWAYS` each through GENERATE-then-sign(-then-sign again)
      directly against `PIVApplet.handle`, including the two claims that matter --
      `ONCE`'s cache surviving a second sign in the same session, and `ALWAYS` demanding a
      fresh `VERIFY` before its second. Also re-verified for real against the fixed
      double: `ykman piv keys generate --pin-policy once`/`--pin-policy always` followed
      by `ykman piv certificates generate` and `age-plugin-yubikey --identity --serial
      ... --slot ...` for both policies succeed end to end in one harness session, same as
      before this fix; a stronger empirical check (driving the sign path itself through
      `age -d`, not just `--identity`'s read) was attempted but blocked on `age`'s own PIN
      prompt requiring a real `/dev/tty` with no stdin protocol -- the same class of
      "interactive with no escape hatch" limitation already documented above for
      `--generate`, not something this item can route around, so the responder-level unit
      tests are the confirmation this item asked for.
