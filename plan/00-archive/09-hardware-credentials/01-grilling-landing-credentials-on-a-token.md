---
tags:
  - type/plan/task
  - scope/pgp
  - scope/age
  - scope/ssh
status: done
blocked-by:
  - "[[plan/00-archive/08-yubikey-device-and-provisioning/02-reconcile-the-docs]]"
---

Settle the two things all three applets share -- capability declaration and touch -- and
confirm that nothing else does. The mechanics of OpenPGP, PIV, and FIDO2 are supposed to
stay entirely inside their respective plugins; the value of grilling first is catching the
moment a "small shared helper" starts turning the device plugin into the hub `plugins.md`
warns about.

> [!NOTE]
> Blocked on the docs reconciliation alone, not on the whole of segments 06 and 08. Every
> decision this grilling stands on has landed -- ADR-0047 and ADR-0049 for the contract and
> `requires:`, ADR-0052 and ADR-0053 for what a double may prove, ADR-0054 through ADR-0059
> for provisioning and the secrets file. What has *not* landed is the prose: `docs/plugins.md`
> still cites ADR-0019's vault-resident device secrets and the per-device
> `private/yubikey/<device-name>/` layout, and grilling the artifact-model question against
> superseded prose is the drift this project's documentation discipline exists to prevent.
> The conformance harness and the hardware doubles block the *implementation* tasks this
> grilling will write, and the segment README carries those blocks.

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
- [x] Read `docs/plugins.md`'s device-capability warning, `docs/protocol.md`'s three
      credential inventories, ADR-0008, ADR-0010, ADR-0017, ADR-0030, ADR-0032, and
      whatever [[plan/00-archive/08-yubikey-device-and-provisioning]] settled about the secrets file
- [x] Settle the `requires:` mechanism and who resolves it
- [x] Settle how a non-exportable credential is represented in the artifact model
- [x] Settle `proof`'s touch cost and whether it changes the `apply`-proves decision
- [x] Settle touch batching's boundary between announcement and policy
- [x] Settle `recover` for token-resident material
- [x] ADR for anything hard to reverse; patch `docs/artifact-model.md` and
      `docs/plugins.md` to match
- [x] Write the implementation task(s) this grilling turns out to need -- one per applet,
      one for the shared mechanism ([[plan/00-archive/09-hardware-credentials/02-landings-in-schema-and-core]]),
      and one for `recover`

> [!NOTE]
> The expected shape held, with one addition the questions above did not anticipate: the
> `requires:` mechanism was already settled by ADR-0049 and ADR-0060, and what was actually
> open was **where a hardware credential lives**. `credentials.<name>.device` could not
> express one credential on two tokens, and the answer -- a top-level `landings` entity --
> absorbed the artifact-model question, the touch-policy question, and the proof-target
> question with it. See the segment README for the inherited decisions.
