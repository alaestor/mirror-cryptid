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
> Deferred a checklist item from [[plan/09-hardware-credentials/02-landings-in-schema-and-core]]:
> "Invocation ordering by (device, applet), with the cached-PIN fallback where ordering
> cannot preserve the applet session." That task's Nix/core work landed without it --
> nothing in `cascade.py`/`session.py` orders a multi-target invocation yet. The
> `--pin-policy once` item below assumes the ordering exists by the time this task runs;
> if it still doesn't, build it here rather than deferring again.

# Tasks
- [ ] Publish `generate-on-card` in the age schema module; PIV cannot import, so there is no
      second recipe
- [ ] Landing `config`: `slot` (mandatory, one of 82-95), `pinPolicy`, `touchPolicy`
- [ ] `apply`: `age-plugin-yubikey --generate` with serial, slot, and policies from the
      landing; the identity stub committed as a `secret`-class artifact
- [ ] `probe`: the landed identity against the credential's current generation, and observed
      policy drift as a `Finding`
- [ ] The break-glass credential and the `mutually-encryptable` group over the pair, with
      the proof's failure message naming both members and the clashing stanza labels
- [ ] `--pin-policy once` interacts with core's (device, applet) ordering -- confirm the
      cache survives a same-applet batch and that the fallback engages when it cannot
- [ ] Through the conformance harness
