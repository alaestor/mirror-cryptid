# Artifact Model

The conceptual core. Everything else is a projection of this.

> [!NOTE]
> This doc's addressing/composition shape was a **wishlist**, not a commitment, pending
> schema UX and feasibility. [schema.md](schema.md) has since confirmed it as workable:
> explicit links (`recovery = "alice/laptop-age-bg"`), no implicit creation, no implicit
> group membership.

## Surface

**Owns:** what an artifact is, the derived/generative split, generations, rules, groups,
composition/addressing, and what `verify` and `proof` each mean.

**Defers:** concrete syntax → [schema.md](schema.md). Where artifacts physically live →
[state.md](state.md). Who implements a rule, and the `probe`/`proof` plugin capabilities →
[plugins.md](plugins.md).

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
  the app home directory** from the secret half.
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
- **Committed atomically.** The rule builds its output in a temporary area; nothing
  touches the app home directory or vault until the plugin's `proof` step (below), where
  implemented, succeeds. A failed proof leaves **zero trace** in state — no partial
  generation, no half-written record — because a directory that doesn't fully explain
  itself violates no-lock-in's hand-writable, self-describing guarantee. A hardware touch
  spent on a failed attempt isn't recoverable, but that's a logging/audit concern, not
  app-home-directory state.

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
  manual bookkeeping. Where that mark physically lives is unsettled and tracked in
  [state.md](state.md#open-questions); the generation store carries no retired mark yet.

Non-destruction here is a choice about **cryptid's own bookkeeping**, not a claim about the
underlying cryptography: cryptid never destroys a record when it has a choice, but some
credential types are physically destructive to rotate regardless (overwriting a hardware
token's resident-key slot loses the old physical key material no matter what cryptid
records). That's a property of the hardware, not a design decision made here.

This is a formalization of the legacy scripts' datetime-prefixed versioning, which was
already doing the right thing crudely. Where and how generations are physically retained
on disk (a similar prefixing scheme, versioned storage, or something else) is
[state.md](state.md)'s call, not fixed here.

## Composition and addressing

A logical name may be **composed of** other logical names — a resident credential and its
break-glass pair, for instance, are two independent, independently-generation-numbered
credentials that happen to be related. That relationship is a fact the **schema declares
explicitly** (structure — nesting or an equivalent explicit field), never something cryptid
infers from a naming convention or a rule's shape.

> [!IMPORTANT]
> Earlier drafts of this model gave rules **structural co-outputs** — one rule producing
> several outputs that were implicitly linked because they came from the same rule. That's
> now rejected: it makes cryptid attach relational meaning to something that isn't
> visibly declared, which is exactly what `principles.md`'s anti-magic invariant forbids.
> A rule can still produce several named artifacts in one generative operation — minting a
> resident credential and its break-glass pair still happens in one hardware-touch
> session — but cryptid attaches no meaning to their being co-outputs beyond "this rule
> produced these." Any relationship the operator wants tracked is a plain schema fact
> sitting next to the names, e.g. (illustrative, not committed syntax):
> ```
> my-host = ssh.keys { primary = { ... }; backup = { ... }; };
> "authorized_keys.txt" = ssh.authorized-keys my-host;
> ```
> See [ADR-0009](adr/0009-composition-is-declared-not-inferred.md).

Operations may target any level of a declared composition. Targeting `my-host` orchestrates
its declared children (`my-host.primary`, `my-host.backup`); targeting `my-host.primary`
acts on just that one. Each child remains self-contained — independently valid,
independently addressable — the parent is an orchestration target, not a load-bearing node
of its own.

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
materialization, and drift is a verify failure. Groups are also where exposure-tier policy
is enforced: *"no `host-resident` member may join `may-login-to-hosts`"* is checkable. See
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

## Verify and proof

Two distinct checking operations, deliberately not merged into one:

| | **Verify** | **Proof** |
|---|---|---|
| Checks | Structural: does the declared/recorded/observed state agree | Functional: does the credential actually work |
| Cost | Cheap, touchless | Costs a hardware touch (where hardware is involved) |
| When it runs | Automatic, run freely and often | Deliberate — an explicit, separately-invoked operation |
| Produces | Nothing (a report; recorded-vs-observed drift self-heals) | Nothing (a report only; purely ephemeral) |
| Plugin support | Every plugin implements `probe` | Optional — implemented only where a joint operation exists to prove |

### Verify

Three sources of truth, and they are not equal:

| Source | Meaning |
|---|---|
| **Declared** | The schema. What *should* exist. |
| **Recorded** | The on-disk state. What we *believe* we did. |
| **Observed** | What probing the card, the filesystem, and the certificates *actually* reports. |

**INVARIANT: the record is a cache, never the authority.**

Every plugin implements a `probe` capability, making `verify` a genuine three-way diff.
When recorded disagrees with observed but both agree with declared, `verify` heals the
record on its own — that's rebuilding a cache from its authoritative source, mechanical
resolution rather than a policy branch. When observed disagrees with *declared*, `verify`
only reports it; that's a real problem requiring a human `plan`/`apply` decision. This
means losing the records is annoying rather than fatal — they can be rebuilt from
observation. In a system whose entire purpose is redundancy, a state file that can desync
into unrecoverability would be an own goal.

Verify also checks the properties the model makes checkable:

- Every declared artifact exists.
- No `secret` artifact exists outside the vault.
- Every group's materialization matches its members.
- No expiry is closer than its warning threshold.
- No exposure-tier policy is violated.

### Proof

`verify` confirms a credential *exists as declared*. It says nothing about whether the
credential actually *works*. That gap is exactly how the live bug happened: an age
break-glass key generated post-quantum against a conventional resident key existed,
structurally, exactly as declared — it just couldn't decrypt anything the resident key
could.

**`proof`** is a plugin-defined functional round-trip check — encrypt something and decrypt
it with each member of a group, sign and verify, authenticate an SSH key against its
stored public half — confirming a credential and anything derived from it (a merged
recipients file, an `authorized_keys` entry) actually functions, not just that it
structurally exists. It's optional per plugin: implemented only where a plugin has a
meaningful joint operation to prove. Age's round-trip clearly qualifies. SSH's break-glass
isn't used to jointly decrypt anything with the resident key, so an SSH plugin may
implement nothing here. PGP's joint operation is not a break-glass pairing at all — it's
the primary certifying its subkeys, and each subkey performing the purpose it was declared
for — which is a sharper case than age's, because card binding fails silently: a subkey can
be structurally present and correctly declared while carrying a certification from the
wrong primary, and `verify` reports that as healthy. Presence of the capability is what
determines applicability — no separate opt-in flag on a group. See
[ADR-0030](adr/0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md).

`proof` climbs a declared composition: proving `my-host` proves its declared children, then
proves whatever merge/derived artifacts consume them.

Because it costs a hardware touch, `proof` shares generative operations' posture —
deliberately invoked, never automatic — even though it produces no artifact and isn't
itself generative. It's a third posture the derived/generative split doesn't capture:
*touches hardware, produces nothing, therefore still gated*. It's also purely ephemeral:
no recorded "last proven" anywhere, because re-running it is always cheap enough to serve
as its own record. Output from cryptid is the confirmation. The only way a previously-passing
proof later fails is if something changed the credential outside cryptid — which no-lock-in
explicitly allows, and is exactly the case `proof` exists to catch.

`proof` is also baked into generative rules themselves: minting or rotating a credential
generates it into a temporary area, proves it, and only then commits — see
[Generative artifacts](#generative-artifacts) above. See
[ADR-0010](adr/0010-proof-is-a-distinct-operation.md) and
[ADR-0011](adr/0011-generative-operations-commit-atomically.md).

## What this buys, concretely

Checked against the forcing function in [protocol.md](protocol.md) — adding a host signing
subkey:

1. Declare a credential: type PGP, purpose signing, exposure `host-resident`, short expiry.
2. Add it to the `signs-on-my-behalf` group.
3. The graph now has a stale derived artifact (the group's materialization) and a missing
   generative artifact (the subkey itself).
4. `plan` reports exactly that, including the touch count for certifying with the primary.
5. `apply` mints the subkey into a temporary area, proves it (where the plugin implements
   proof), commits it, and regenerates every derived artifact downstream.

No script was edited.
