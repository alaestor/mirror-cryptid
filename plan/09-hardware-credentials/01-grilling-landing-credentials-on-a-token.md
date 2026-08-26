---
tags:
  - type/plan/task
  - scope/pgp
  - scope/age
  - scope/ssh
status: todo
blocked-by:
  - "[[plan/06-ssh-and-the-plugin-contract]]"
  - "[[plan/08-yubikey-device-and-provisioning]]"
---

Settle the two things all three applets share -- capability declaration and touch -- and
confirm that nothing else does. The mechanics of OpenPGP, PIV, and FIDO2 are supposed to
stay entirely inside their respective plugins; the value of grilling first is catching the
moment a "small shared helper" starts turning the device plugin into the hub `plugins.md`
warns about.

## Questions to settle

- **What is a `requires:` block, concretely?** `plugins.md` gives the shape by example
  (`card-present: yubikey-primary`, `pin: admin`, `touch: 2`). Is it schema-declared,
  plugin-reported through `describe`, or both? Who resolves it -- core, or the plugin
  asking core for what it needs?
- **What refuses an unsatisfiable requirement, and when?** A credential declaring
  `device = "yubikey-primary"` where that token is unprovisioned, absent, or is a
  different physical token than the serial in the inventory says.
- **Is a hardware credential's material an artifact at all?** A resident key is
  non-exportable by definition, so the generation directory holds a *reference* and a
  public half, not the secret. The artifact model assumes outputs; this is the case where
  the output is on the token and cryptid holds only bookkeeping.
- **What does `proof` cost, and who decides to pay it?** ADR-0010 already makes `proof`
  deliberately invoked rather than automatic because it spends touches. If
  [[plan/05-age-and-joint-operations]] decided `apply` proves before committing, that
  decision now has a hardware price and gets re-examined under it.
- **Touch batching: announcement, or enforcement?** Counting touches off for the operator
  is presentation. Refusing to start an operation whose touch budget exceeds some limit is
  policy, and policy in core is what ADR-0003 forbids rules from carrying.
- **Break-glass pairing, end to end.** `protocol.md` requires each resident key to keep an
  algorithm-compatible break-glass key with distinct material. Two of the three plugins
  have to actually build that pairing here, and the operator's existing inventory contains
  a known-incompatible pair that has to be diagnosable rather than merely refused.
- **What is `recover` for a credential that lives on a token?** ADR-0032 makes it
  mandatory and ADR-0017 binds the recovery invariant to instructions rather than
  toolchain availability. "Your key is on a YubiKey you no longer have" is the case that
  tests whether that framing survives contact.

> [!TIP]
> `oct`'s key-to-card surface, `age-plugin-yubikey`'s slot and PIN-policy behaviour, and
> `ssh-keygen -sk`'s resident-key flags are external-ecosystem questions, and all three
> move fast -- `docs/tooling.md` already flags `sq` and `oct` as such. See
> [[plan/README]]'s grilling-task convention.

# Tasks
- [ ] Read `docs/plugins.md`'s device-capability warning, `docs/protocol.md`'s three
      credential inventories, ADR-0008, ADR-0010, ADR-0017, ADR-0030, ADR-0032, and
      whatever [[plan/08-yubikey-device-and-provisioning]] settled about the secrets file
- [ ] Settle the `requires:` mechanism and who resolves it
- [ ] Settle how a non-exportable credential is represented in the artifact model
- [ ] Settle `proof`'s touch cost and whether it changes the `apply`-proves decision
- [ ] Settle touch batching's boundary between announcement and policy
- [ ] Settle `recover` for token-resident material
- [ ] ADR for anything hard to reverse; patch `docs/artifact-model.md` and
      `docs/plugins.md` to match
- [ ] Write the implementation task(s) this grilling turns out to need -- expect one per
      applet, plus one for the shared capability mechanism
