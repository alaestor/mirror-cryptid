# Artifact Model

The conceptual core. Everything else is a projection of this.

> [!NOTE]
> This doc's addressing/composition shape was a **wishlist**, not a commitment, pending
> schema UX and feasibility. [schema.md](schema.md) has since confirmed it as workable:
> explicit links (`meta.recovery = "alice/laptop-age-bg"`), no implicit creation, no implicit
> group membership.

## Surface

**Owns:** what an artifact is, how outputs depend on their inputs, generations, rules,
groups, composition/addressing, and what `verify` and `proof` each mean.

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

## Outputs and their inputs

There is one structural fact about an artifact, and everything else is declared separately:

> An output must be reproduced when its inputs change.

That is the whole model. Every artifact is an output, every output names the inputs it
consumes, and the graph resolves the rest. Nothing is classified into safe and dangerous
tiers; there is no taxonomy of artifact kinds to place a new artifact into.

### Inputs are not only files

The word does more work than a build system's version of it. An input is anything a
production step consumes that determines the result:

- **Files** — a secret key, a public certificate, another output.
- **Entropy** — what key generation consumes. Freshly drawn every time.
- **A hardware event** — a touch, a card in a slot, a PIN entered.
- **An operator's decision** — the expiry date being signed in, a revocation's reason code.

Treating the last three as inputs rather than as evidence of a special kind of artifact is
what collapses the old special cases. Key generation has no *file* inputs, but it has
entropy, and entropy read twice is not the same value — so re-running it does not rebuild
the key, it produces a different one. Signing a new expiry has file inputs and a decision
input; when the decision changes, the output re-derives. Neither needs a category. Both are
the one rule applied to inputs of different kinds.

### The only question worth asking

Because inputs differ in whether they survive, the model asks exactly one thing of each:

> **Can this input be read again at the moment the output needs rebuilding?**

- **Re-readable.** Rebuild freely; a missing output is a cache miss, and the fix is
  automatic. A public key from a secret key, merged `recipients.txt`, the imported tool
  keystore. A `rebuild` operation reconstructs the public half of the app home directory
  from the secret half on this basis.
- **Never re-readable.** Entropy, a touch, a decision made once. The output cannot be
  rebuilt, only created anew as a different artifact, so producing one is deliberate and
  its absence is a decision the operator makes, never something cryptid resolves.
- **Re-readable now, but destructible.** The input still exists, and the output's entire
  purpose is the window after it stops existing. A revocation certificate and a paperkey
  backup are both this: derived from a secret key, valuable exactly when that secret key is
  gone. They must be produced in advance, and — the operative consequence — **must never be
  deleted on the assumption they can be remade**, because the assumption is false precisely
  when it is load-bearing. See
  [ADR-0035](adr/0035-garbage-collection-keys-off-reproducibility-not-class.md).

> [!IMPORTANT]
> This question answers regenerability and deliberately nothing else. It does not tell you
> where an artifact is stored (`class`), how reachable its private material is
> (`exposure`), or whether producing it prompts the operator (a verb's `requires:` block).
> Those are three separate declarations that already exist, and an earlier version of this
> doc claimed a single derived/generative split answered all of them. It does not, and the
> attempt to make it do so is what put a false regenerability premise into garbage
> collection.

### Derived and generative, as vocabulary

The two words remain accurate English and stay in use throughout these docs: a public key
*is* derived from a private key, and minting a credential *is* generative. What they are
not is a structural classification an artifact carries, and no schema field has ever
recorded one. Read them as shorthand for the two common ends of the question above, not as
a binary every artifact must be sorted into. See
[ADR-0034](adr/0034-artifacts-are-outputs-with-declared-inputs.md).

### Committing irreversibly

Where a production step is irreversible or costs a hardware touch, it commits atomically:
the rule builds its output in a temporary area, and nothing touches the app home directory
or vault until the plugin's `proof` step (below), where implemented, succeeds. A failed
proof leaves **zero trace** in state — no partial generation, no half-written record —
because a directory that doesn't fully explain itself violates no-lock-in's hand-writable,
self-describing guarantee. A hardware touch spent on a failed attempt isn't recoverable,
but that's a logging/audit concern, not app-home-directory state. See
[ADR-0011](adr/0011-irreversible-operations-commit-atomically.md), whose decision this
restates in the vocabulary above without changing it.

### Where the build-system analogy breaks

An output whose inputs cannot all be read again is **not reproducible**. You cannot rebuild
it; you can only create it anew, which produces a *different* artifact. Therefore:

> The graph is **create-once-then-verify**, not rebuild-on-demand.

Say this out loud in any implementation, because the instinct to "just re-run the build" is
exactly wrong for part of the graph and would silently destroy key material.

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

The materialization is an ordinary output and the group is an ordinary target: `apply`
builds the file, `probe` reports whether it still matches the members, `proof` round-trips
it. Which plugin does that work is `materializedBy`, derived by the evaluator from the one
type the members share
([ADR-0042](adr/0042-any-declared-artifact-is-a-verb-target.md)), and it lands at
`<class>/<materializedBy>/<group-name>/<generation>/<output>` like everything else
([state.md](state.md#every-artifact-is-a-versioned-plugin-owned-output)).

It re-derives on its own. Changing a member leaves it stale, so `plan` includes it in the
downstream closure of whatever the operator named, and `apply` rebuilds it — a step whose
inputs are all re-readable, so it never mints, never prompts, and never spends a touch
([ADR-0045](adr/0045-apply-re-derives-the-downstream-closure.md)). A rebuild that would
produce identical bytes commits nothing and says so, because a generation exists only
alongside a real production event. Staleness that survives, because the operator ran
`verify` rather than `apply`, is a `verify` finding: `verify` heals records, never
artifacts.

One deliberate shortfall for now. The merge consumes the **current** generation of each
member and no other, where this doc's [Generations](#generations) section promises "all
generations not marked retired". The retired mark does not exist on disk
([state.md](state.md#open-questions)), and reading its absence as "nothing is retired" would
mean the recipients file only ever grows and old material stays a recipient forever — wrong
in the dangerous direction rather than the safe one. Rotation is what first produces a
generation anyone would retire, and rotation is not designed yet.

Groups are where cross-credential invariants live. "Anything encrypted to the resident key
must also be encrypted to break-glass" stops being a rule the operator remembers and
becomes a property of the set — both are members, the recipients file is the
materialization, and drift is a verify failure. Groups are also where exposure-tier policy
is enforced: *"no `host-resident` member may join `may-login-to-hosts`"* is checkable. See
[threat-model.md](threat-model.md#exposure-tier).

> [!NOTE]
> The `groups` submodule (there is no separate `groups.nix`; it lives in `schema.nix`
> alongside `credentials`) and `materializedBy` are both implemented.
> [ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md) settles that members must
> share one `type`, which is how "which plugin materializes and exercises this group"
> avoids being inferred: it's read off the members' declared type, never guessed from what
> the key material is capable of, and surfaces to core as the derived `materializedBy`
> (ADR-0042). That attribute is named for the work rather than for the members precisely so
> the gap below can be closed later without contradicting it. That rule has a real gap,
> deliberately unsolved here: genuine crossover — an SSH key usable as an age recipient,
> say — has no expression under the current single-type-group model, and the type-sharing
> rule forbids it outright rather than accommodating it. If that needs solving, it likely
> isn't an extension of groups as specified above but a different, more pipeline-shaped
> concept: multiple typed inputs, a convergence step, multiple typed outputs, each tested
> by its own plugin. Worth deciding if it's ever needed, not before.

## Device secrets and their materialization

A hardware token's PINs, PUK, and management key are artifacts too, and they exercise a
corner of this model groups don't: a **generative** artifact — minted material, never
re-readable — that also has a **derived** materialization built over it, rather than over a
set an operator chose.

Each applet a device declares under `provision` gets its own `secret`-class artifact,
minted by that applet's provisioning step and consuming entropy or an operator's typed
value exactly as any other minted credential does; provisioning is a wipe, so a change to
policy re-mints the whole applet's secret rather than converging a field, and PIN rotation
alone is the in-place exception, a new generation applied without disturbing the applet's
contents. See [plugins.md](plugins.md#device-secrets) for what "provisioning" and
"rotation" cover, and [ADR-0057](adr/0057-device-secrets-are-per-applet-with-a-derived-per-device-materialization.md)
and [ADR-0056](adr/0056-provisioning-is-a-wipe-and-rotation-is-the-only-in-place-operation.md)
for the decisions.

The operator-facing file — one legible file per token, `KEY=value` — is this model's
**materialization**, structurally the same output a group produces over its members
([Groups](#groups) above): an ordinary target with a name, a path, and generations, that
re-derives when a member goes stale and never mints or spends a touch of its own. What
differs from a group is membership. A group's `members` are a human's choice, written down
because nothing else could supply it; this materialization's members are **derived**, read
off exactly which applets that device declares under `provision`
([ADR-0023](adr/0023-artifact-paths-are-derived-not-declared.md)) — there is no `members`
list to declare, and no way for it to disagree with what was actually provisioned. Derived
is not anonymous: it is still a verb target like any other artifact
([ADR-0042](adr/0042-any-declared-artifact-is-a-verb-target.md)) and reachable by a typed
edge a plugin declares ([ADR-0040](adr/0040-credential-references-are-typed-edges-a-plugin-declares.md)).

Cryptid never reads this file back. A device secret resolves from the artifact and reaches
a plugin by descriptor, the same as every other secret; the file has exactly one consumer,
and that consumer is a human deciding whether to `source` it. See
[ADR-0058](adr/0058-the-secrets-file-is-operator-facing-and-cryptid-never-reads-it-back.md).

This also answers the question this section exists to settle: **does a hardware
credential's material count as an artifact?** Yes, on the same terms as anything else here
— an output with declared inputs, sitting in the never-re-readable branch of
[the only question worth asking](#the-only-question-worth-asking) — and its being minted
onto a piece of hardware rather than into a file changes nothing about that classification.
`proof` for it means the applet's own verb contract, answered by the stored secret
authenticating, spending a retry rather than a touch; see
[plugins.md](plugins.md#the-credential-verb-contract-applied-to-a-device).

## Landings

A **landing** is one credential's residence on one device. It exists because a credential
and a token do not between them hold the facts their pairing has: which slot the key
occupies, what touch policy that slot was configured with, what fingerprint the token
reports, and how far behind the credential this particular token has fallen. Those are
facts about the pair, and a `device` field on the credential could carry none of them once
a credential may live on more than one token.

It is an artifact on this model's ordinary terms — an output with declared inputs, in the
never-re-readable branch of [the only question worth asking](#the-only-question-worth-asking),
since its inputs are entropy or existing material *plus a hardware event*. Its outputs are
the public half the applet emits and, where the tool keeps one, a **stub**: the file a tool
is pointed at in place of a private key, which is not key material but names a serial and a
slot and travels wherever secrets travel, so cryptid stores it `secret`-class
([ADR-0067](adr/0067-a-hardware-credentials-stub-is-secret-class.md)). A credential type
whose tool keeps no stub — `pgp`, since `oct` has no keyring — simply has no such output,
and the binding is the fingerprint in the public certificate against the card's own ident.

**This answers, for a credential, the question [device secrets](#device-secrets-and-their-materialization)
answered for a token's PINs:** the artifact is the *binding*, not the material. Nothing
about the private half sitting on hardware rather than in a file changes its classification;
what changes is that the output cryptid holds is a record of where the material went and a
public half to check it against.

### Generations move per landing

Each landing versions on its own. Rotating a credential landed on two tokens mints a new
generation of the credential and leaves both landings stale; each is re-applied when its
token is next in hand. That is deliberate rather than tolerated — an operation requiring
every token present in order to rotate would make the safe arrangement, a backup token in a
drawer, the inconvenient one.

A stale landing is a `verify` PROBLEM, not the recorded-versus-observed drift that
[Verify](#verify) heals on its own. Both halves can be internally consistent while the token
carries generation `@3` of a credential now at `@4`, and that divergence needs a human
decision.

### Origin, and what it costs

A landing's **origin** is a published recipe rather than a field
([ADR-0065](adr/0065-origin-is-a-recipe-and-discoverability-is-a-parameter.md)), because the
two possibilities consume different inputs:

- `generate-on-card` — entropy and a hardware event. No copy ever existed off the token,
  which is also why **at most one landing of a credential may select it**: run twice it
  mints two different keys wearing one name. Such a credential has no vault artifact at all;
  its public half is produced by its landing.
- `copy-to-card` — an existing vault credential and a hardware event. The original is not
  disturbed, exactly as no other generative operation deletes vault material, and this is
  what deploys one credential onto a second token.

The trade is [protocol.md](protocol.md)'s backup rule applied at the finest grain: a
credential in two places has confidentiality `min(place₁, place₂)`, so a `copy-to-card`
credential is `offline`, not `hardware`, and says so in its `exposure`. It buys
recoverability and multi-token deployment and it costs the guarantee that the material never
existed off the token.

### Proof runs against the landing

Proving the credential without proving the landing leaves exactly the silent failure
[ADR-0030](adr/0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md)
describes: a subkey structurally present, correctly declared, and certified by the wrong
primary or written to the wrong slot. So the landing is the proof target, and
[ADR-0044](adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md)'s gate applies at
that granularity — a landing's `apply` commits only if the landing's proof succeeds.

Because that proof costs touches, each plugin owes the *cheapest proof that discriminates*.
`pgp` checks the certification binding from the public certificate, which is free, and
spends a touch only on the per-purpose function check rather than round-tripping every
subkey because it can.

## Recipes

> [!IMPORTANT]
> This concept was called a **rule** until
> [ADR-0048](adr/0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md). The two
> were the same object seen from two sides — a rule was the plugin's implementation of a
> unit of work, a recipe is that plugin's published entry for the same work — and the
> distinction was maintained by nothing. `recipe` is the current term. Prose elsewhere in
> `docs/` still says "rule" and is not yet swept; read it as "recipe".

A recipe is an operation a plugin performs on declared inputs to produce a declared output
together with a proof that the output is what it claims. It declares:

- **inputs** — artifacts it consumes, as qualified ingredient entries: a reference plus
  whatever the recipe's own schema says may qualify it
- **outputs** — artifacts it produces
- **requirements** — what human interaction it needs (vault open, card present, admin PIN,
  N touches) — see [plugins.md](plugins.md)
- **a proof** — how this recipe demonstrates its own output is what it claims, which gates
  the recipe's irreversible `apply`
  ([ADR-0044](adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md))

Note what a recipe does *not* declare: any classification of what kind of artifact it
makes. An earlier version of this list carried a fourth entry, `class`, holding "derived or
generative" — which both collided with the confidentiality `class` an artifact actually
declares (`secret` or `public`) and recorded a distinction no schema field ever kept. A
recipe's inputs already say everything the graph needs.

Recipes are named, and a plugin publishes its whole menu of them in its own schema module.
The operator selects one — explicitly where a group names the recipe that materializes it,
derivedly where a credential's `type` and `purpose` determine it. That is what keeps
[ADR-0003](adr/0003-rules-forbid-policy-branching.md) honest: a recipe must not infer
*whether or what* to do, and naming the recipe in schema is how the operator supplies the
decision that would otherwise be a branch. It is also why selecting a recipe a plugin does
not offer is refused at evaluation time rather than discovered at run time.

Recipes are the unit that plugins implement. "Mechanism" transformations like QR encoding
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
| Plugin support | Every plugin implements `probe` | Every plugin implements `proof`; the answer is `not-applicable` where a target has no joint operation |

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
- Every landing carries the credential's current generation. A stale one is a PROBLEM, not
  drift to heal.
- No exposure-tier policy is violated.

Expiry is checked too, but by the plugin rather than by core: it is a property of the
certificate, enforced by every consumer that reads the key and by no mechanism of
cryptid's, so the plugin returns it as a finding of its own
([ADR-0038](adr/0038-judgment-follows-scope.md)).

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
structurally exists. It applies wherever there is a meaningful joint operation to prove.
Age's round-trip clearly qualifies. SSH's break-glass isn't used to jointly decrypt anything
with the resident key, so an SSH plugin may have nothing to prove for any target it is
handed. PGP's joint operation is not a break-glass pairing at all — it's
the primary certifying its subkeys, and each subkey performing the purpose it was declared
for — which is a sharper case than age's, because card binding fails silently: a subkey can
be structurally present and correctly declared while carrying a certification from the
wrong primary, and `verify` reports that as healthy. See
[ADR-0030](adr/0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md).

Applicability is a property of the **target**, not of the plugin. `age` proves an encryption
group and has nothing to say about a group of signing keys; `pgp` proves a certified subkey
and has nothing to say about a lone certify-only primary. So every plugin implements
`proof`, and the answer is `proved`, `failed`, or `not-applicable` with a reason. Declining
is something a plugin says, not something core infers from a missing implementation, and
there is still no opt-in flag anywhere in the schema
([ADR-0043](adr/0043-proof-is-mandatory-and-answers-per-target.md)).

A published recipe makes proof mandatory rather than deliberate.
`recipe = "mutually-encryptable"` asserts that every member is usable as a recipient
alongside every other, which is a claim about what works and not about what was declared, so
a group that names it commits its materialization only if a proof against that
materialization succeeds ([ADR-0046](adr/0046-mutually-encryptable-gates-a-groups-apply-on-a-proof.md),
[ADR-0048](adr/0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md)). For age this
asks the tool rather than re-implementing its rules: age's stanza labels already forbid a
post-quantum recipient from sharing a file with a conventional one, and the client refuses
the mismatch. The live break-glass bug was never "encrypted but undecryptable" — age would
have declined to encrypt.

There is no `policy.mutually-encryptable` boolean anymore; both `age` and `pgp` publish
`mutually-encryptable` as a recipe instead. `ssh` publishes a different recipe,
`grant-usable`, because the underlying question is unanswerable for a credential type with
no encryption mode, not merely false — naming `mutually-encryptable` on an `ssh` group is
refused generically, the same way any unpublished recipe name is. See
[Recipes](schema.md#recipes) in the schema reference for the current vocabulary.

### Known gaps, and a future rework of `verify`

Found during the manual recovery walkthrough (2026-08-25), reasoning through what `verify`
actually buys once the vault is closed:

- **`verify` is not well-defined as a single level.** Its real justification isn't
  cheapness (`sq inspect` vs. an actual sign/verify round-trip cost about the same once a
  vault happens to be open) — it's that it demands *nothing* from the operator, ever: no
  passphrase, no vault, no hardware touch, under any circumstance, so it stays safe to run
  unattended and constantly. Conflating "structural-only" with "cheap" in one verb is
  muddled and worth splitting into distinct, named levels rather than one `verify`:
  - **glance** — today's `verify`: public-facing only, valid with the vault closed.
  - **gaze** — deeper: vault open, reconciles public against private, cheap functional
    checks (no hardware touch spent).
  - **audit** — `proof`, run against every item, touch budget and all.

  This is an off-the-cuff split, not a committed design — recorded so it isn't
  rediscovered from scratch, not to be implemented as specified here. Part of it has since
  arrived on its own terms rather than as a level: `proof` is built, deliberately invoked,
  and `verify` is still touchless. What remains unresolved is only the middle rung, a
  vault-open reconciliation of public against private that spends no touch. Two plugins is
  not enough evidence to design a level nobody has yet needed.
- **RESOLVED — the `probe` gap was a missing judgment, not discarded evidence.** This
  entry originally said core's `verify.check()` gathers `observed["key"]` and drops it. The
  framing predates [ADR-0038](adr/0038-judgment-follows-scope.md): core may judge only the
  flat shared base, and whether a plugin's own secret files are present inside its own box
  is the plugin's claim to make. Nobody was forming the judgment, and the plugin was the one
  with the fact in hand. The fix is a `Finding` returned by `probe` when the vault is open
  and the declared secret material is absent, which is the channel
  [ADR-0036](adr/0036-verify-severity-is-an-operator-setting-not-a-property-of-a-finding.md)
  already provides.
- **RESOLVED — `apply` proves before committing, and the gate lives in the plugin.** The
  reason it did not was structural rather than an oversight: the temporary area is
  `generations.stage()`, driven by the plugin inside its own `apply`, and core sees one
  atomic call with no handle on staged state. So the plugin proves what it built before it
  commits, and core is not the enforcer — a cost named rather than hidden, with the
  conformance harness as the place it becomes checkable. See
  [ADR-0044](adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md).

`proof` climbs a declared composition: proving `my-host` proves its declared children, then
proves whatever merge/derived artifacts consume them.

Because it costs a hardware touch, `proof` is deliberately invoked and never automatic,
even though it produces no artifact at all. The gate follows from what it consumes rather
than from what it makes: *touches hardware, produces nothing, therefore still gated*. This
is the ordinary reading of a `requires:` block, and it is one of the cases the old
derived/generative split had no room for. It's also purely ephemeral:
no recorded "last proven" anywhere, because re-running it is always cheap enough to serve
as its own record. Output from cryptid is the confirmation. The only way a previously-passing
proof later fails is if something changed the credential outside cryptid — which no-lock-in
explicitly allows, and is exactly the case `proof` exists to catch.

`proof` is also baked into minting and rotation themselves: the rule generates into a
temporary area, proves it, and only then commits — see
[Committing irreversibly](#committing-irreversibly) above. The gate is inside the plugin,
because the temporary area is, so proof's touches are counted in the plugin's own
`requires:` rather than added by core. See
[ADR-0010](adr/0010-proof-is-a-distinct-operation.md),
[ADR-0011](adr/0011-irreversible-operations-commit-atomically.md), and
[ADR-0044](adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md).

Atomicity reaches one plugin call and no further. An invocation that mints a credential and
then re-derives a group consuming it can leave the first committed and the second not; that
is correct, since minted material cannot be un-minted, and re-running `plan` reports exactly
the work that remains.

## What this buys, concretely

Checked against the forcing function in [protocol.md](protocol.md) — adding a host signing
subkey:

1. Declare a credential: type PGP, purpose signing, exposure `host-resident`, short expiry.
2. Add it to the `signs-on-my-behalf` group.
3. The graph now has a stale derived artifact (the group's materialization) and a missing
   generative artifact (the subkey itself).
4. `plan` reports exactly that, including the touch count for certifying with the primary.
5. `apply` mints the subkey into a temporary area, the plugin proves it, commits it, and
   every derived artifact downstream regenerates in the same invocation.

No script was edited.
