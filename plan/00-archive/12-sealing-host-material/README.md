---
tags:
  - type/plan/segment
  - scope/schema
  - scope/age
blocked-by:
  - "[[plan/00-archive/09-hardware-credentials]]"
---

`age-encrypt`: the mechanism that seals private material so it can leave the vault at all.

[ADR-0071](../../docs/adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md)
closed a question `schema.md`, `plugins.md`, and `state.md` had each deferred. It is cryptid's,
because the one step that moves a private key out of the vault should not be the only step
cryptid cannot plan, prove, or version -- and it is a mechanism the **`age` plugin** publishes
rather than a package of its own, because encrypting to age recipients in age's vocabulary is
age's operation.

This is the first mechanism anything ships, so it is also the first real exercise of
[[plan/00-archive/09-hardware-credentials/11-outputs-become-dispatchable]]. That task is core's and is
done; this segment starts from a working `outputs`.

## What the feature is

A `host-resident` credential is one whose private material has to end up in a file on a
networked machine -- a builder that signs unattended, a host that decrypts its own secrets.
Cryptid mints that material offline, in the vault, where it is certified, generation-numbered
and recoverable. The gap is the last hop: getting it out without it ever existing in the clear
anywhere in between.

Sealing is that hop, and it is one transformation:

> private material from the vault, plus the public keys of whoever may open it,
> in -- an encrypted blob only those recipients can open, out.

**Cryptid seals to the operator's own recipients, never to the host.** The protocol this
serves, end to end: cryptid mints `alice/builder-sign`, seals it to the admin age keys, the
operator drops the sealed blob into their flake's agenix secrets, and agenix's own rekey
re-encrypts it to the builder's host key and deploys it. Cryptid's job ends at "safe to hand
to a deployment system". The builder's host key was minted by sshd; cryptid never saw it, and
the schema has no way to name foreign material on purpose.

That is not a limitation to design around -- it is what makes the feature provable. Every
recipient is one the operator can open, so `proof` can decrypt and compare against the
material it claims. A recipient set with nothing the operator can open is refused at
evaluation.

The worked fixture is `tests/schema/valid/protocol-v0.1.0.nix`'s `outputs."builder-sign-sealed"`,
whose comment carries the deployment story in full.

## What falls out of the existing model rather than being invented here

- **Re-sealing on change is not a feature, it is ADR-0034.** The blob declares its inputs, so
  adding or removing a recipient makes it stale and `plan` re-derives it. agenix's "rekey
  everything" chore is cryptid's ordinary downstream closure -- which is exactly why the word
  "rekey" had nothing left to name here.
- **Currency is judged by inputs, never bytes.** Age ciphertext is randomised, so byte
  comparison would mint a generation on every run. Recorded input generations decide.
- **Proof is decrypt-and-compare**, preferring the cheapest openable recipient -- vault before
  token, since a touch on every `apply` is a feature people work around.
- **`recover` is the host operator's instructions** with cryptid gone, per ADR-0032, rendering
  recipients as literal age strings rather than credential names.

It is *not* [[plan/00-archive/13-the-path-query]]. Sealing produces new material; a path query locates
material that already exists. The sealed blob is one of the things an operator's own export
script later locates and moves.

## Scope beyond sealing

ADR-0078 makes `mechanism` menu-published, which is a change to the schema every mechanism
answers to, not just this one. So `qrencode` and `pgp-paperkey` need their menus published in
the same breath -- the existing fixtures name them and would otherwise stop evaluating. That
is task `01`, and it lands before the `age` work.

# Associated Tasks
