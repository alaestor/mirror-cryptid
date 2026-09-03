# Cryptid

A declarative provisioner and maintainer of cryptographic identities: the credentials,
their storage, and the operations that create, rotate, and recover them.

## Language

**App home directory**:
The directory holding the vault and cryptid's plaintext state. Storage-agnostic —
whether it's a partition, a plain directory, or something else is not cryptid's concern.
_Avoid_: persistent partition, the device (legacy, storage-specific)

**Vault**:
The abstract encrypted store of `secret`-class artifacts, "open" once its passphrase has
been supplied. Backend (a LUKS container, an age-encrypted tarball, ...) is a pluggable
implementation choice, not fixed by cryptid. Invariant: passphrase-only unlock — no
keyfiles, no hardware token, no detached header.

**Host**:
Any environment holding a host signing subkey. Cryptid doesn't care whether it's
ephemeral, persistent, bootable-USB, or something else — it's just another credential
holder to provision for.

**Confidentiality class**:
Every artifact is exactly one of `secret` (must reside inside the vault) or `public`
(may reside in the app home directory's plaintext state).

**Exposure tier**:
How reachable a credential's private material is: `offline` (vault-only, air-gapped),
`hardware` (on a token, non-exportable), or `host-resident` (a private key file on a
networked machine — the weakest tier).

**Resident key**:
The live, in-use private key material for a credential — on a hardware token or a host,
per its exposure tier. Paired with a break-glass key when the credential requires backup.

**Break-glass key**:
Distinct private key material, kept in the vault, backing up a resident key's
*capability* (not a copy of the resident key itself). Exists only where backup is
policy-required; must be algorithm-compatible with the resident key it backs up.
Break-glass is an operator's convention, never cryptid's structure: it is an ordinary
declared credential that joins a group only by being listed. An earlier draft had `meta.recovery = "breakglass"` conjure one
implicitly, and that is recorded as the wrong call ([principles.md](docs/principles.md)).
Where a credential's only copy is on one token, cryptid emits a [[Diagnostic]] and leaves the
judgment to the operator ([ADR-0070](docs/adr/0070-pgp-accepts-hardware-exposure-for-a-primary-and-the-sig-collision-is-unrepresentable.md)).

### Artifact model

**Artifact**:
Anything a rule produces — the unit the model tracks: a private key, a public key, a
merged `recipients.txt`, a QR code, even the generated `RECOVERY.md`. Confidentiality
class and exposure tier are properties artifacts carry.
_Avoid_: object, resource

**Credential**:
An artifact whose purpose is authenticating, encrypting, or signing on someone's behalf —
the subset of artifacts `protocol.md`'s inventory concerns itself with (PGP, age, SSH key
material). Not every artifact is a credential — a QR code or a merged `authorized_keys`
isn't.
_Avoid_: key (ambiguous with cryptographic key material generically), identity

**Schema-of-schemas**:
The schema's shape: a small, genuinely type-agnostic core (fields true of every
credential regardless of type) with each plugin contributing its own additional options
on top, the same way a NixOS service module layers type-specific options onto a common
`enable`/`package` base. See [ADR-0012](docs/adr/0012-schema-is-a-nix-module-system-with-a-shared-base.md).
_Avoid_: flat schema, one big attrset (the earlier, rejected shape)

**Recipe**:
An operation a plugin performs on declared inputs to produce a declared output together
with a proof that the output is what it claims — ingredients in, cake and a proof it is a
cake out. The unit plugins implement, and the unit an operator selects: a plugin publishes
its menu of named recipes in its own schema module, so selecting one the plugin does not
offer is unrepresentable rather than checked, exactly as an unknown `type` is. Selection is
explicit where a group names its recipe and derived where a credential's `type` and
`purpose` determine it, the way `materializedBy` is derived and never written down. A
recipe takes arguments, so a group's members are qualified ingredient entries rather than
bare names — where `authorized_keys` per-line options belong, being properties of the grant
rather than of the key. A recipe owns its own proof, and gates its own irreversible apply
on it; `policy.mutually-encryptable` is one `age` recipe rather than a property core
understands. It declares no classification of the artifact it makes: an earlier version
listed a `class` of "derived or generative", which both collided with
[[Confidentiality class]] — the `class` an artifact actually declares — and recorded a
distinction no schema field ever kept. See
[ADR-0048](docs/adr/0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md).
_Avoid_: **rule**, the retired name for this same concept — a rule was the plugin's
implementation and a recipe its published entry for the same work, and maintaining the
distinction bought nothing. Prose predating ADR-0048 still says "rule"; read it as
"recipe". _Avoid_: treating a recipe as a synonym for a group policy — group properties
are the first instance, not the whole concept.

**Plugin**:
An extension: a separate executable adding a credential or mechanism capability, invoked
by cryptid core via a fixed set of verbs (`describe`/`plan`/`apply`/`probe`/`export`) —
the interface *between* the plugin and core, never exposed in the schema. Three kinds, and
they partition *capabilities* rather than packages — one package may publish a credential
type and [[Mechanism]]s over that type's format:
_mechanism_ (pure transformation — QR encoding, format conversion, [[Sealing]] host
material; the ordinary case, and the only kind that touches `secret`-class material
outside a credential's own type, which is why sealing is cryptid's rather than
an external tool's), _credential_ (owns a credential type end to end, including how it
lands on a token — `pgp`, `age`, `ssh`), and _device_ (owns a physical token's generic
lifecycle — reset, PIN/PUK/management-key policy, touch policy, retry counters,
attestation, serial enumeration — shared across whatever credential types live on it;
`yubikey`). A credential plugin declares a *dependency* on device capabilities rather
than the device plugin knowing about credential types. Each plugin is its own Nix
[[Plugin package]] with its own dependency closure, so the set a build was composed with
derives the valid values of a credential's `type`, exactly as backend composition derives
`vault.provider`'s. Plugins speak JSON on stdin/stdout and may be written in any language;
cryptid's own core and every first-party plugin are Python. Contrast [[Backend]].
_Avoid_: using "plugin" for the vault backend; "workflow" (considered and rejected as a
schema-declared concept — see [[Multi-target invocation]])

**Plugin package**:
The Nix package a plugin ships as: its executable in `bin/`, and its schema module at
`share/cryptid/<name>/plugin.nix`, both from one output. `<name>` has exactly one source
— the package's `pname`, shaped `cryptid-plugin-<name>` — since the name is load-bearing
twice (the `type` enum entry, and the executable's own name) and can't come from two
places. `mkCryptidPlugin` is the builder that produces this shape and is what makes a
malformed layout (missing/duplicate schema module) impossible for anyone using it.
`cryptid.official-plugins`/`cryptid.thirdparty-plugins` (both `listOf package`) are where
a build composes its set; the split is purely ergonomic, never mechanical — nothing
downstream can tell which list a given plugin package arrived through. First-party `pgp`
is one of these packages too, not an entry point of the main `cryptid` derivation, per
[ADR-0041](docs/adr/0041-a-plugin-is-a-package-carrying-both-halves.md). An official
plugin is registered twice, not once: once as a package (above), and once more in the
older `cryptid.plugins : attrsOf path` — kept alive on purpose as a pure-eval devtool
registry for `checks.schema`'s fixture corpus, which merges in synthetic test-only
plugins and can't tolerate a package's `share/` output without forcing a build during
evaluation. A known wart (ADR-0041), not a settled shape. Does not extend to
[[Backend]] — a backend has no `$PATH`-external boundary to cross, so it stays an
in-tree flake module.
_Avoid_: discovering a plugin's name or layout by reading its `share/` directory —
that needs import-from-derivation, which this shape specifically avoids

**Backend**:
An infrastructural dependency cryptid's core relies on, not an extension — currently only
the vault backend (LUKS container, age-encrypted tarball; see [state.md](docs/state.md)),
selected by the deployment-wide `vault.provider` schema field. Has its own verb set
(`init`/`open`/`close`/`status`/`rekey`), distinct from a plugin's, because it produces no
artifact and isn't credential- or mechanism-shaped. `vault.provider`'s valid values are
derived from whichever backend modules a given cryptid build was composed with — a
closed, build-time set, not a hardcoded exhaustive list or a runtime `$PATH` lookup. See
[ADR-0016](docs/adr/0016-vault-provider-enum-derived-from-build-composition.md). Contrast
[[Plugin]].

**Device inventory**:
A device plugin's own declaration of a physical token's identity (name, serial, purpose),
kept as one record per token rather than repeated on every credential that happens to
live there. A credential's `device = "yubikey-primary"` field references this record by
name; it doesn't restate the token's facts. Public, unlike [[Device secret]].

**Applet**:
One of the independent applications resident on a token — OpenPGP, PIV, FIDO2 — each with
its own PINs, its own key slots, and its own reset. The unit at which cryptid decides what
it may touch: ownership is per applet, not per token, since a token may hold credentials
from more than one source. Contrast [[Provisioning]].

**Provisioning**:
Bringing an *applet* to a declared configuration — its PINs, PUK, retry counters, and
policies — as distinct from [[Landing]] a credential onto it. Declared per applet by the
presence of a `provision.<applet>` block; an applet with no such block is one cryptid never
provisions and holds no secrets for. It is a **wipe, not a convergence**: `apply` on a
drifted, already-provisioned applet resets it and reconfigures from stock — there is no
per-field in-place fixup, because which fields are freely changeable is unknowable
vendor/firmware trivia. Rotating a PIN is the one in-place exception, a new generation of
that PIN's [[Device secret]] applied without a reset. See
[ADR-0054](docs/adr/0054-applet-provisioning-is-declared-by-presence.md) and
[ADR-0056](docs/adr/0056-provisioning-is-a-wipe-and-rotation-is-the-only-in-place-operation.md).
_Avoid_: device setup, initialization (both blur the applet boundary), convergence (there is
none here)

**Endangered credentials**:
The credentials a reset would take with it: those declared onto the same device *and* the
same [[Applet]] the reset is scoped to. Enumerated by core, never by the device plugin,
which is barred from knowing what a credential is — core joins `credentials.<name>.device`
against the applet each credential plugin names in its own `describe`. Applet-scoped, not
device-wide: wiping PIV does not endanger the OpenPGP subkeys on the same token, and saying
it does is the false alarm
[ADR-0055](docs/adr/0055-cryptid-touches-only-the-applets-it-was-told-to-touch.md) exists to
prevent. Named in `plan`'s output and in the sentence `apply` asks the operator to agree to.
_Avoid_: affected, impacted, at-risk — they blur "will be destroyed" into "is somehow
involved"

**Landing**:
One credential's residence on one device: the pairing of a [[Credential]] and a token,
declared top-level as `landings.<credential>.<device>` and addressable as a verb target of
its own. Not a property of either half -- it carries the [[Slot]], the touch policy that
slot was configured with, and its own generations, so a credential copied onto two tokens
has two landings that move independently and may lag each other. Independent of
[[Provisioning]]: cryptid may land a credential on an applet it does not provision,
prompting for that applet's PIN rather than resolving one it holds. Its artifacts split
across both sides of [[Confidentiality class]] -- a stub on `secret`, a record on
`public` -- so as a [[Path query]] target it is two names, `.secret`/`.public`, not one;
each resolves to the single file its side's plugin writes, and the plugin's own record
(`landing.json`) is never itself a name. See
[ADR-0081](docs/adr/0081-a-landing-is-addressed-per-side-not-per-pairing.md).
_Avoid_: deployment, binding, installation

**Origin**:
Whether a landing's key material came into being on the token (`generate-on-card`, no copy
ever existed off it) or was copied there from material that exists elsewhere
(`copy-to-card`). A published recipe rather than a field, because the two consume different
inputs and have different recovery stories. Choosing `copy-to-card` is choosing a weaker
credential in exchange for recoverability and multi-token deployment; only `pgp` offers the
choice, since PIV and FIDO2 cannot import.

**Discoverability**:
Whether a token alone can produce the reference to a key it holds, or a [[Stub]] is
required to find it. OpenPGP and PIV are always discoverable (`oct status` reports every
slot; `age-plugin-yubikey` scans the retired slots); FIDO2 is discoverable only with
`ssh-keygen -O resident`, so for `ssh` alone it is a declared parameter -- and a
load-bearing one, since a non-discoverable credential whose stub is lost is unreachable
even with the token in hand.

**Stub**:
The file a tool keeps to reach a key it cannot hold -- `ssh-keygen -K`'s "private" file,
which is really a FIDO2 credential handle, or `age-plugin-yubikey`'s
`AGE-PLUGIN-YUBIKEY-1...` identity. Not key material and not a secret in the cryptographic
sense, but shaped like one: it names a serial and a [[Slot]], it is what the tool is
pointed at in place of a private key, and it travels wherever secrets travel. Cryptid
therefore stores it `secret`-class, in the vault, alongside the credential's public half in
plaintext state. A credential type whose tool keeps no stub -- `pgp`, since `oct` has no
keyring -- simply has no such artifact; the binding is then the fingerprint in the public
certificate against the card's own ident, which `oct status` reads back without a PIN.
_Avoid_: handle, pointer, shadow key

**Slot**:
The addressable position on an [[Applet]] that one key occupies. Its vocabulary is the
applet's, never cryptid's: OpenPGP has exactly three (SIG, DEC, AUT) fixed one-to-one to
`purpose`; PIV has the twenty retired slots (82-95) `age-plugin-yubikey` scans; FIDO2 has
none at all, and `-O application=ssh:<name>` discriminates credentials instead. Declared
explicitly wherever it is a choice, derived wherever it is a fact of the applet, and never
unified into one field across the three.

**Double**:
A stand-in for hardware in a test. *Tier one* records a pinned tool's invocation at the
process boundary and proves claims about cryptid; *tier two* answers the real tools' APDUs
behind a virtual reader and proves claims about a token's state machine. Never selectable
from inside cryptid — a switch that chooses a double is a way to forge provisioning state.
See [ADR-0052](docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary.md) and
[ADR-0053](docs/adr/0053-a-double-is-substituted-outside-cryptids-code.md).
_Avoid_: mock, simulator, fake (used loosely and interchangeably elsewhere)

**Isolation harness**:
The environment a tier-two [[Double]] runs inside, in which no path to real hardware exists
— not a reader the tools are pointed away from, but a place where none is reachable. The
guarantee belongs to the harness rather than to any invocation's correctness. See
[ADR-0063](docs/adr/0063-a-hardware-double-is-isolated-by-namespace-not-by-addressing.md).
_Avoid_: bare "harness", which is the [[Conformance harness]] elsewhere; sandbox, which is
Nix's word here

**Device secret**:
The vault-resident PIN/PUK/management-key material for one *applet* on a physical token —
per applet, not per token, so provisioning OpenPGP alone can never rewrite a record holding
PIV's PINs. The private counterpart to Device inventory: inventory is the public record of
a token's identity, a device secret is the secret-class material needed to administer one
applet. Produced from entropy or an operator-declared [[Producer]] and a hardware
interaction, so it can never be reproduced and is versioned as a generation like anything
else in that position — persisted before it is applied to the token, so the only reachable
failure is a secret cryptid holds that the token hasn't accepted, never the reverse. A
policy change re-mints it wholesale (provisioning is a wipe); rotating a PIN mints a new
generation in place, applet contents untouched. Delivered to a dependent credential
plugin's `requires:` block by resolving it from the open vault rather than re-prompting the
operator every session. Not a `Credential` — it authenticates the operator to the device,
not on anyone's behalf, and can't be `verify`d for content-correctness since PINs and PUKs
aren't readable off hardware, only whether one is set. Not schema-declared, keeping secret
material out of Nix source. Exists per [[Applet]], and only for applets the token declares
under `provision` — cryptid mints an applet's PINs exactly when it provisions that applet.
Lives at `private/yubikey/<device-name>/<applet>/`, per [state.md](docs/state.md). See
[ADR-0019](docs/adr/0019-device-secrets-are-vault-resident-artifacts.md), amended by
[ADR-0057](docs/adr/0057-device-secrets-are-per-applet-with-a-derived-per-device-materialization.md)
for this granularity.
_Avoid_: credential (this isn't one), PIN file

**Materialization**:
An operator-facing file merging several artifacts' current generations into one readable
target — `recipients.txt` over a group's members, or the per-device `KEY=value` file over
an [[Applet]]'s-worth of [[Device secret]]s. A group's materialization has **declared**
members, chosen by the operator; a device's has **derived** members, read off exactly which
applets that device declares under `provision`, so there is no member list to write or to
disagree with the schema. Either way it is an ordinary verb target — named, generationed,
`apply`-built, `probe`-checked — never a special file outside the model. Cryptid never
reads a materialization back as its own input; it resolves the artifacts it merges
directly. See
[ADR-0057](docs/adr/0057-device-secrets-are-per-applet-with-a-derived-per-device-materialization.md)
and
[ADR-0058](docs/adr/0058-the-secrets-file-is-operator-facing-and-cryptid-never-reads-it-back.md).
_Avoid_: export (this is not the deferred export mechanism; a materialization is generated
by an ordinary recipe, an export mechanism would consume one)

**Producer**:
An operator's declared source for one minted value the schema needs but cryptid must not
choose the shape of — a device secret's PIN, PUK, or management key. Exactly one of two
spellings: `{ prompt = true; }`, an operator interaction, or `{ command = [ argv ]; }`, an
external program's stdout read from a pipe and shown verbatim in `plan`. The owning plugin
publishes the value's format constraint (digit count, byte length) and validates a
producer's output against it before the value reaches hardware; an unselected producer, or
one whose output fails the constraint, is refused. The constraint is a floor on format,
never on entropy — cryptid cannot tell a weak producer from a strong one. See
[ADR-0059](docs/adr/0059-a-secrets-producer-is-declared-and-its-output-is-validated.md).
_Avoid_: generator (only half the spellings generate; the other half prompts)

**Requires block**:
A plugin verb's static declaration of what it needs to run (`vault-unlocked`,
`card-present: yubikey-primary`, `pin: admin`, `touch: 2`) — a manifest of totals, not a
sequencing spec. Declared per verb, not per plugin, since a credential plugin's `probe`
(read-only) and `apply` (mint/rotate) have genuinely different requirements. Touch
*ordering* and batched announcement ("touch 3 of 7") across a multi-target invocation is
computed by cryptid core from the union of `requires:` across the resolved target list —
a plugin has no visibility into the rest of the invocation, so it declares only its own
totals, never order. It is declared twice, for two audiences: `describe`'s per-verb block
is a **ceiling** — the most that verb could need over any target — which core prechecks
capability against before it has resolved anything, and which the [[Conformance harness]]
reads to pick a verb's tier. A ceiling is a bound, not a precondition: `plan` declares
`vault-unlocked` and is called with the vault shut as a matter of course. `plan`'s block is
**binding**: computed against resolved targets, and what core actually budgets and prompts
from. A plugin reached without its *binding* requirements met is being called wrong and
raises, rather than answering `not-applicable`. See
[ADR-0049](docs/adr/0049-requires-is-a-ceiling-in-describe-and-binding-in-plan.md).
_Avoid_: reading tier eligibility off `plan` — that makes it depend on the fixture in hand

**Plugin contract**:
The part of the plugin interface a third party cannot be conformant without: the
JSON-on-stdio framing, the verb set, descriptor delivery, `probe`'s `facts`, and the
shapes core itself parses. Everything cryptid's own plugins merely happen to share is
*convention* and is free to differ — `export`, `describe`, and `probe`'s `observed` have
three shapes across three plugins, which is the correct number and not a defect to fix.
Carries a single monotonic integer version in `describe`'s answer; core refuses one it
does not recognise and never negotiates. See
[ADR-0047](docs/adr/0047-the-plugin-contract-is-small-and-versioned-by-an-integer.md).
_Avoid_: agreeing a shape core does not read, which is an ABI invented against nothing

**Conformance harness**:
The project's one planned specification, shipping as both a package and a flake check:
point it at any plugin executable and passing is what conformant means, with prose beside
it rather than instead of it. Judges **per verb**, aggregating to a per-plugin verdict, and
counts a plugin declining a verb as conformant — a plugin answering `not-applicable` for
every target is exercising an option ADR-0043 deliberately left it. Runs three tiers (a
fake core asserting wire shape, simulated hardware, real hardware), with a verb's tier read
from its `describe` ceiling.
_Avoid_: asserting a plugin's private vocabulary — the harness checks that an answer has
the contract's shape, never which words are inside it

**Multi-target invocation**:
`plan`/`apply`/`proof` accepting more than one explicit named target in a single call,
batching interaction (one unlock, a predictable drumbeat of touches) across all of them —
cryptid's entire answer to what the legacy scripts called a batch operation (e.g.
`extend-keys`). Deliberately not a declared, named "workflow" concept, and no
property-based filter language (`type == age and exposure != offline`) lives in core:
targets are exact declared names only (pattern/glob matching deferred, not designed).
Anything resembling filtered bulk selection is an external script's job — it queries the
schema (already Nix, so trivial) and calls cryptid with the resulting name list, same
posture as [[Export]].
_Avoid_: workflow, porcelain (both considered and rejected as core concepts at this
level; "porcelain vs. plumbing" still applies *within* a plugin's own implementation, but
not to cryptid's own command surface)

**Output**:
Any artifact, named by what it is rather than how it was made — every artifact is the
output of some rule, and declares the [[Input]]s it consumes. The one structural fact the
model asserts is that an output must be reproduced when its inputs change. Outputs carry no
kind or category; storage is `class`, reachability is `exposure`, and prompting is a verb's
`requires:` block, each declared separately. See
[ADR-0034](docs/adr/0034-artifacts-are-outputs-with-declared-inputs.md).
_Avoid_: derived artifact, generative artifact (as *categories* — see below)

**Input**:
Anything a rule consumes that determines its output, which is broader than files: a secret
key or another output, but equally the **entropy** key generation draws, a **hardware
event** (a touch, a card present, a PIN), or an **operator's decision** (the expiry being
signed in, a revocation's reason code). Inputs differ in whether they can be read again
when the output needs rebuilding, and that difference — not any property of the artifact —
is what makes some outputs freely regenerable and others impossible to reproduce.

**Reproducible**:
Of an output: every input it was produced from can still be read at the moment it would
need rebuilding. The only thing the input question answers, and the test garbage collection
uses to decide what it may delete without confirmation
([ADR-0035](docs/adr/0035-garbage-collection-keys-off-reproducibility-not-class.md)). Three
cases matter: inputs re-readable (a public key from a secret key — a cache miss, fixed
automatically); inputs never re-readable (entropy, a touch — cannot be rebuilt, only
created anew as a different artifact); and inputs readable now but destructible, where the
output exists precisely for the window after they are gone (a revocation certificate, a
paperkey backup — must be produced in advance and must never be deleted on the assumption
it can be remade).

**Derived** / **generative**:
Descriptive English, retained throughout the docs — a public key *is* derived from a
private key, minting a credential *is* generative — but **not** a classification an
artifact carries. No schema field ever recorded one. An earlier model treated the pair as a
load-bearing binary answering storage, prompting, versioning and regenerability at once; it
answered only the last, and did so wrongly for artifacts like revocation certificates that
consume no entropy yet cannot be regenerated.

**Generation**:
One immutable, dated instance of a logical artifact's name (`alice/laptop-age@2`),
created only alongside an actual production event — a mint, a rotation, a rebuild;
cryptid never produces two generations with identical content. Generations belong to
[[Output]]s, never to a credential as a whole: each of a credential's artifacts carries its
own `@N` under its own path and they advance at different rates, since extending an expiry
signs a new public certificate while leaving the secret key where it was, and only rotation
moves both. Rotation appends a generation; nothing is
overwritten. The **current** generation is *the* artifact -- what every consumer and every
[[Path query]] means by the name; older ones are backup and posterity, and are prunable at the
operator's direction. Cryptid's own bookkeeping about a generation is never destructive by
choice — where the underlying credential type is itself physically destructive to
rotate (e.g. overwriting a hardware token's resident-key slot), that's a property of the
hardware, not a cryptid design decision. See [state.md](docs/state.md) for the on-disk
`@N`/write-timestamp mechanics.

**Export**:
Copying an artifact out of the app home directory to wherever the operator needs it. Not
cryptid's: it is a script the operator writes, which asks a [[Path query]] where a thing is
and does the copying, encrypting, or deploying itself
([ADR-0079](docs/adr/0079-cryptid-answers-a-path-query-and-does-not-export.md)). Distinct
from the `export` **plugin verb**, which emits an artifact's public material as a *value* (a
certificate, a recipient string) and never a location.
_Avoid_: bundling (early, looser name for the same idea)

**Group**:
A named set of credentials interchangeable for some purpose (e.g. `may-decrypt-my-files`),
materialized into a derived artifact (a merged `recipients.txt`). Cross-credential
invariants — algorithm compatibility, exposure-tier policy — are checked against a group's
membership, not tracked per-pair. A group is an ordinary [[Target]]: verbs are called on it
directly, and it carries a derived [[MaterializedBy]] naming the plugin that builds its
file.

**Target**:
A declared name a verb is called about. Credentials and groups both qualify; an
an identity never does, since naming one expands to the credentials that declare it.
`outputs` are declared but not yet resolvable, because mechanism plugins do not exist.

**MaterializedBy**:
The plugin that builds a group's output artifact, derived by the evaluator from the one
`type` its members share and never written by the operator. Named for the work rather than
for the members, so that relaxing the shared-type rule later — genuine crossover, an SSH key
usable as an age recipient — would be an argument about membership rather than a
contradiction of the attribute's own name.
_Avoid_: a group's "type" (it has none; its members do)

**Hard relation**:
A relationship between artifacts that a plugin itself enforces or defines structurally —
e.g. PGP's primary key certifying its subkeys. Not every credential type has one; a
plugin without a structural mechanism (SSH, age) has no hard relations at all. Contrast
[[Soft relation]].

**Soft relation**:
A relationship expressed only by naming convention (e.g. an `alice/`-prefixed credential
name) — pure documentation for the operator's own legibility, with zero meaning cryptid
enforces or checks. Distinct from the composed-of relationship in `artifact-model.md`, which is explicit
declared schema structure; a soft relation is neither declared structure nor
plugin-enforced, just a label. The age resident/break-glass compatibility bug (see `protocol.md#known-gaps`) is
handled as a soft relation checked behaviorally by `proof` and group policy, not promoted
to a hard relation — no schema-level link was needed to catch it, only a tested output.

**Verify**:
The three-way diff between declared (schema), recorded (on-disk state), and observed
(probed reality). Cheap and automatic; the record is a cache, not authority — verify heals
recorded-vs-observed drift on its own but only reports declared-vs-observed drift.
_Avoid_: proof, check (reserve "proof" for the distinct operation below)

**Proof**:
A plugin-defined functional round-trip check (encrypt/decrypt, sign/verify, SSH auth)
confirming a credential and anything derived from it actually works — distinct from
verify's structural diff. Costs a hardware touch so it's deliberately invoked rather than
automatic, and is purely ephemeral: no recorded outcome. Every plugin implements it, and the
answer is per [[Target]]: `proved`, `failed`, or **not-applicable**, the last being a real
answer about a target with no joint operation to perform, distinguishable from a failure.
_Avoid_: "optional per plugin" (applicability is the target's property, not the plugin's)

**Presence**:
Whether *that* physical token -- the serial a [[Device inventory]] record holds -- is in the
reader. Core asks a device plugin through a **targetless verb**, the way `describe` is asked,
handing it a serial and taking back a tri-state: `present`, `absent`, or `unable-to-look`.
Not a [[Target]] and not an artifact: it has no path, no class, no generation, and nothing to
version -- it is an observation that is stale the moment it is given. The tri-state carries
the same distinction `probe`'s `exists: null` does, because an empty answer from a tool that
could not look is not the same fact as an absent token. Resolved in the interaction budget
beside a PIN, once per distinct device, so a wrong token refuses an invocation before
anything moves. See [ADR-0069](docs/adr/0069-presence-is-a-targetless-device-verb-answering-a-tri-state.md).
_Avoid_: serial enumeration (the mechanism one applet family happens to use, not the concept)

**Diagnostic**:
One of cryptid's own findings, carrying a **name**, whose level the operator sets --
`settings.diagnostics.<name>` over `off | debug | info | warn | error`. The name set is
core's and closed; an unknown name is refused at evaluation rather than silently ignored,
because a policy the operator believes they set and did not is the failure this vocabulary
exists to prevent. Governs cryptid's findings only, never what a wrapped tool prints. Distinct
from `warnings-as-errors` and `--werror`, which say how strict *one run* is rather than what a
finding is worth. See [ADR-0073](docs/adr/0073-diagnostics-are-named-and-levelled-individually-by-the-operator.md)
and [ADR-0036](docs/adr/0036-verify-severity-is-an-operator-setting-not-a-property-of-a-finding.md).

**Mechanism**:
A pure transformation a [[Plugin]] publishes: declared artifacts in, a new artifact out. The
publishing plugin is the one that owns the *format* being operated on, and the name follows —
`age-encrypt`, `pgp-paperkey` — while a transformation no format owns is a plugin in its own
right under a bare name, as `qrencode` is. Published in a menu in the plugin's schema module
exactly as a [[Recipe]] is, so naming one nobody publishes is unrepresentable rather than
checked; the menu entry declares the arguments the [[Output]] carries under `config`, from
which its [[Input]]s are derived rather than authored. See
[ADR-0078](docs/adr/0078-a-mechanism-is-published-in-a-menu-and-names-its-own-arguments.md).
_Avoid_: treating "mechanism plugin" as a package rather than a capability -- one package may
publish a credential type and mechanisms over that type's format.

**Sealing**:
Age-encrypting private material so that it may leave the [[Vault]] at all -- the `age-encrypt`
[[Mechanism]]. Nothing about it is special: it is an ordinary artifact with declared
[[Input]]s, generation-numbered and garbage-collected like any other, and it is a mechanism
rather than an external tool only because the operation needs the opened vault's `secret`-class
material. Cryptid seals to the operator's *own* recipients and stops; the hop to a host belongs
to whatever deployment system owns it, since material cryptid did not produce cannot be named
at all. See
[ADR-0071](docs/adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md).
_Avoid_: **rekeying** -- borrowed from agenix, where it names the re-encrypt-everything sweep
that [[Generation]]s and downstream closure already handle here, and colliding with the
[[Vault]] backend's own `rekey` verb, which is the passphrase change and keeps the word.

**Path query**:
Cryptid's answer to "you made X -- where is X now?": given a [[Target]] and a [[Generation]]
(the newest unless another is named), the filesystem path of that target's one file. It
produces nothing, has no [[Proof]], and is the whole of cryptid's involvement in [[Export]].
A `secret`-class artifact is answerable while the [[Vault]] is open, since the boundary is
the vault and not cryptid's process; with the vault shut the query cannot answer at all. A
target declared but never applied is an error, never a would-be path
([ADR-0079](docs/adr/0079-cryptid-answers-a-path-query-and-does-not-export.md)). Every
declared artifact resolves to exactly one file per generation -- `pgp`'s revocation
certificate is a recipe-published output in its own right rather than a second file
alongside a credential's certificate, which is what keeps this a plain join instead of
needing a name for "which file"
([ADR-0080](docs/adr/0080-revocation-is-a-recipe-published-artifact-not-a-role.md)) -- and a
[[Landing]] resolves per side rather than per pairing for the same reason
([ADR-0081](docs/adr/0081-a-landing-is-addressed-per-side-not-per-pairing.md)).
_Avoid_: **deployment projection** -- a declared `deployments.<name>` layout that cryptid
copied into, considered and not built; **export**, which is what the operator does with the
answer; **role** -- considered as a name for disambiguating multiple files in one box, and
dropped once the one box that needed it (`pgp`'s public box) stopped holding more than one
file. The word is also already taken, for a key inside a device secret's payload
([ADR-0061](docs/adr/0061-a-role-keyed-secret-payload-is-cores-convention.md)).

**Downstream closure**:
The set of steps `plan` adds beyond the names the operator typed: every declared artifact
downstream of a target whose own inputs can all be read again. Printed before anything runs,
and never generative, so a cascaded step cannot mint, prompt, or spend a touch. Distinct from
a filter or query, which core does not have — the edges are declared and the walk is
deterministic.

> **Note:** "cryptid protocol" (an operator's own deployment policy — e.g. a specific
> choice of cloneable USB plus ephemeral NixOS) and "cryptid host" (a bootable live-USB
> project that consumes this app) are historical/adjacent naming from the legacy scripts.
> Neither is modeled here — this repo is only the app. See `docs/brainstorming/README.md`
> Background for the full history.
