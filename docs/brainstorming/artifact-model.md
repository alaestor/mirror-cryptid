# Artifact Model

The conceptual core. Everything else is a projection of this.

## Surface

**Owns:** what an artifact is, the derived/generative split, generations, rules, groups,
dependency resolution, and what `verify` means.

**Defers:** concrete syntax → [schema.md](schema.md). Where artifacts physically live →
[state.md](state.md). Who implements a rule → [plugins.md](plugins.md).

---

## The central idea

Every operation cryptid performs **results in something**. Extending a key produces a new
certificate with a later expiry. Rotating produces new keys. Merging produces a recipients
file. Encoding produces a QR code.

So model the **outputs**, not the operations.

> The schema declares **artifacts**. Rules **produce** artifacts from other artifacts.
> Dependencies resolve automatically.

This is a build graph — with the crucial difference that the builds are impure, touch
hardware, consume entropy, and are irreversible.

The payoff is that many things that currently need bespoke handling collapse into one
mechanism:

- A public key is an artifact derived from a private key.
- `recipients.txt` is an artifact derived from a set of public keys.
- A QR code is an artifact derived from a file.
- A paperkey backup is an artifact derived from a certificate.
- An imported `sq` keystore is an artifact derived from the vault's key material.
- **The recovery runbook** is an artifact derived from the rule definitions themselves —
  see [principles.md](principles.md). Prose that regenerates cannot drift.

None of these need special cases. They are all *rules with inputs and outputs*.

## The critical split: derived vs generative

This is the most load-bearing distinction in the design.

### Derived artifacts

Deterministic. Reproducible from their inputs. Freely regenerable at any time.

Examples: public key from private key; SSH pubkey read off the card; merged
`authorized_keys`; merged `recipients.txt`; QR encodings; paperkey output; the imported
tool keystore.

Properties:
- No confirmation required. No touch budget. No versioning needed.
- Can be rebuilt on demand. A `rebuild` operation reconstructs **the entire public half of
  the persistent partition** from the secret half.
- If one is missing or stale, that is a *cache miss*, and the fix is automatic.

### Generative artifacts

Random, irreversible, requiring hardware and human consent.

Examples: key generation; on-card provisioning; PIN assignment; signing a new expiry into
a certificate; generating a revocation certificate.

Properties:
- Require explicit intent, a dry-run gate, and a touch budget.
- Must be versioned as generations; producing one never overwrites its predecessor.
- If one is missing, that is a **decision**, not a cache miss. The system must ask, never
  silently regenerate.

> [!IMPORTANT]
> This single distinction gives the system a safe/automatic tier and a
> dangerous/deliberate tier for free, and it tells you exactly where the confirmation gate
> belongs. Almost every UX question — "should this prompt?", "can this run
> unattended?", "does this need a plan step?" — is answered by which side of the line an
> artifact falls on.

### Where the build-system analogy breaks

Generative artifacts are **not reproducible**. You cannot rebuild them; you can only
create them anew, which produces a *different* artifact. Therefore:

> The graph is **create-once-then-verify**, not rebuild-on-demand.

Say this out loud in any implementation, because the instinct to "just re-run the build"
is exactly wrong for half the graph and would silently destroy key material.

## Generations

Logical names are stable. Physical identities are immutable.

```
alice/laptop-age@1  age1xyz…  created 2024-03-01  retired 2025-06-01
alice/laptop-age@2  age1abc…  created 2025-06-01  active
```

- Rotation **appends** a generation. Nothing is ever overwritten or deleted in place.
- Configuration elsewhere (git config, host configs) references the *logical name*, never
  a fingerprint. Fingerprints stay confined to the state records.
- Retired generations are retained so existing ciphertext remains readable.
- Derived artifacts that consume a set — merged recipients, `authorized_keys` — consume
  *all generations not marked retired*. This gives graceful rotation windows with no
  manual bookkeeping.

This is a formalization of the legacy scripts' datetime-prefixed versioning, which was
already doing the right thing crudely. See [state.md](state.md) for how generations are
recorded on disk and garbage collected.

## Groups

A **group** is a named set of credentials that are interchangeable for some purpose.

```
group "may-decrypt-my-files"  → members: age resident, age break-glass
group "may-login-to-hosts"    → members: ssh resident, ssh break-glass
group "signs-on-my-behalf"    → members: card sign subkey, host sign subkeys
```

A group's **output artifact** is its materialization: `recipients.txt`,
`authorized_keys`, a published keyring. The legacy `mergepubs` scripts already implement
this; groups simply give it a name.

Groups are where cross-credential invariants live. "Anything encrypted to the resident key
must also be encrypted to break-glass" stops being a rule the operator remembers and
becomes a property of the set — both are members, the recipients file is the
materialization, and drift is a verify failure.

Groups are also where exposure-tier policy is enforced: *"no `host-resident` member may
join `may-login-to-hosts`"* is checkable. See
[threat-model.md](threat-model.md#exposure-tier).

## Rules

A rule declares:

- **inputs** — artifacts it consumes
- **outputs** — artifacts it produces
- **requirements** — what human interaction it needs (vault open, card present, admin PIN,
  N touches) — see [plugins.md](plugins.md)
- **class** — derived or generative

Rules are the unit that plugins implement. "Mechanism" transformations like QR encoding
are not a special plugin kind — they are the *ordinary* case. Credential plugins are the
unusual ones, because they consume entropy and hardware.

### Co-outputs express relationships

The resident/break-glass relationship is **structural, not referential**. The rule that
provisions a resident SSH credential declares its outputs as:

```
card slot occupied
public key            (public)
break-glass privkey   (secret)
break-glass pubkey    (public)
```

One rule, four outputs. There is no pointer from one credential to another that could be
forgotten or fall out of sync — you cannot have one without the other, because they are
the same node's outputs.

This is the answer to "every time I request a resident key, I get the break-glass output
as a consequence of it existing." Creation is expressed by co-outputs; *consumption* is
expressed by group membership. The two mechanisms together fully describe the relationship
without a single cross-reference.

**OPEN:** does the break-glass output belong to the same *credential* or is it a second
credential produced by the same rule? Affects naming (`alice/laptop-ssh.breakglass`
vs `alice/laptop-ssh-bg`) and whether it can be rotated independently. Independent
rotation is a stated goal, which argues for two credentials from one rule.

## Verify

Three sources of truth, and they are not equal:

| Source | Meaning |
|---|---|
| **Declared** | The schema. What *should* exist. |
| **Recorded** | The on-disk state. What we *believe* we did. |
| **Observed** | What probing the card, the filesystem, and the certificates *actually* reports. |

**INVARIANT: the record is a cache, never the authority.**

Every plugin implements a `probe` capability, making `verify` a genuine three-way diff.
This means losing the records is annoying rather than fatal — they can be rebuilt from
observation. In a system whose entire purpose is redundancy, a state file that can desync
into unrecoverability would be an own goal.

Verify also checks the properties the model makes checkable:

- Every declared artifact exists.
- No `secret` artifact exists outside the vault.
- Every group's materialization matches its members.
- No expiry is closer than its warning threshold.
- No exposure-tier policy is violated.

## What this buys, concretely

Checked against the forcing function in [protocol.md](protocol.md) — adding a host signing
subkey:

1. Declare a credential: type PGP, purpose signing, exposure `host-resident`, short expiry.
2. Add it to the `signs-on-my-behalf` group.
3. The graph now has a stale derived artifact (the group's materialization) and a missing
   generative artifact (the subkey itself).
4. `plan` reports exactly that, including the touch count for certifying with the primary.
5. `apply` mints the subkey, records the generation, and regenerates every derived artifact
   downstream.

No script was edited.
