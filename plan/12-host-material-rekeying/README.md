---
tags:
  - type/plan/segment
  - scope/core
blocked-by:
  - "[[plan/09-hardware-credentials]]"
---

The `rekey` mechanism plugin: re-encrypting private material for delivery to a specific
host, agenix-style.

[ADR-0071](../../docs/adr/0071-host-material-rekeying-is-a-first-party-mechanism-plugin.md)
closed a question `schema.md`, `plugins.md`, and `state.md` had each deferred -- it is a
first-party mechanism plugin, not an external tool, because the one step that moves a private
key out of the vault should not be the only step cryptid cannot plan, prove, or version.

This is the first plugin of the `mechanism` kind, so it is also the first real exercise of
[[plan/09-hardware-credentials/11-outputs-become-dispatchable]]. That task is core's and
lands first; this segment starts from a working `outputs`.

The operator protocol driving it: a PGP signing subkey, `host-resident`, minted offline and
delivered to a builder host under age encryption to a declared recipient set --
`tests/schema/milestone/protocol-v0.1.0.nix`'s `outputs."builder-sign-for-builder"`.

## What the feature is

A `host-resident` credential is one whose private material has to end up in a file on a
networked machine -- a builder that signs unattended, a host that decrypts its own secrets.
Cryptid mints that material offline, in the vault, where it is certified, generation-numbered
and recoverable. The gap is the last hop: getting it to the host without it ever existing in
the clear anywhere in between.

Rekeying is that hop, and it is one transformation:

> private material from the vault, plus the public keys of whoever may open it,
> in -- an encrypted blob only those recipients can open, out.

Concretely, for the protocol above: the `alice/builder-sign` private key is age-encrypted to
the recipients the operator names, and the result is a file that is safe to copy, to commit,
or to hand to a deployment system, because opening it requires a key the builder holds and
cryptid never had. This is what agenix does; the difference is that the material's origin,
its certification, its generation and its recovery instructions are all cryptid's already, so
the last hop should not be the one step that falls outside the model.

`plugins.md` gives the reason it stays *inside* cryptid, and it is not the transform shape:
the operation needs the opened vault's `secret`-class material. An external tool doing this
needs either direct vault access -- a containment break -- or cryptid handing out raw private
material. Neither is acceptable, so the tool is a plugin.

What falls out of the existing model rather than being invented here:

- **Re-encryption on change is not a feature, it is ADR-0034.** The blob declares its inputs,
  so adding or removing a recipient makes it stale and `plan` re-derives it. agenix's "rekey
  everything" chore is cryptid's ordinary downstream closure.
- **Proof is decrypt-and-compare**: the blob opens with a declared recipient's key and yields
  the material it claims. That is a real joint operation, so this plugin has a `proof` worth
  the name rather than a `not-applicable`.
- **`recover` is the host operator's instructions** with cryptid gone, per ADR-0032.

It is *not* [[plan/13-deployment-projection]]. Rekeying produces new material; a projection
places existing files somewhere. The rekeyed blob is one of the things a projection would
later place.

## Two questions this segment must settle before it builds

- **The name collides.** `docs/state.md` already uses **rekey** for the vault backend verb
  that changes the unlock passphrase without touching contents. Two unrelated operations
  under one word, in one project's vocabulary, is the ambiguity `CONTEXT.md` exists to
  prevent. Either the plugin takes another name (`envelope`, `enclose`, `deliver`) or the
  vault verb does, but not both. This is why `rekey` is not yet in `AGENTS.md`'s scope list.
- **What class is an encrypted blob?** [[Confidentiality class]] says `secret` material must
  reside inside the vault -- and the entire purpose of this artifact is to leave it. It is
  private key material, and it is also encrypted at rest to recipients cryptid chose, which
  is the same argument that lets a `public` artifact sit in plaintext state. The milestone
  fixture writes `class = "secret"` as a placeholder; that is a guess, not a decision.

# Associated Tasks
