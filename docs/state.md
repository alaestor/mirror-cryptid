# State

## Surface

**Owns:** the on-disk layout, the vault backend abstraction, versioning and garbage
collection, record keeping, and the disposability of tool state.

**Defers:** what artifacts *are* → [artifact-model.md](artifact-model.md). Which specific
tools → [tooling.md](tooling.md). Classification rules → [threat-model.md](threat-model.md).
Concrete schema fields, including the export mechanism sketched below →
[plugins.md](plugins.md).

---

## INVARIANT: all state lives in one place

> Cryptid keeps no state outside the app home directory, and everything is recoverable
> from that directory alone.

The ISO is read-only by design. Only the app home directory is writable. Nothing in
`$HOME`, nothing in `/etc`, nothing that survives only in RAM.

## INVARIANT: state is hand-writable

Per [principles.md](principles.md), cryptid must not be required to work with cryptid's
state:

- Plain files, obvious names, no index, no database, no binary formats.
- Manually creating a correctly-named, correctly-placed file must work exactly as if
  cryptid had produced it — this is how the legacy scripts behaved, and it remains the
  standard.
- Cryptid reads the filesystem as it finds it, and produces nothing it could not also
  accept from a human.
- Every file's meaning is apparent from its path plus `cat`.

## Layout

```
root/
├── schema/
│   └── default.nix
├── RECOVERY.md
├── vault.img              # or vault.age — backend chosen by the schema's vault.provider
├── public/
│   ├── pgp/
│   ├── age/
│   └── ssh/
└── private/                # the open vault, exists only while the vault is open
    ├── pgp/
    ├── age/
    └── ssh/
```

The top two path levels are fixed and cryptid's alone to decide: a credential's
`class` (`secret` or `public`, per [threat-model.md](threat-model.md)) picks
`private/` or `public/`; its `type` picks the plugin subdirectory. `protocol.md`'s
credential inventory — PGP, age, SSH — is what currently populates that second level;
a new plugin adds a new subdirectory, nothing else changes. A device plugin follows the
same rule, one level deeper than a credential does: `private/yubikey/<device-name>/<applet>/`
holds one applet's device secret — its PINs, PUK, and management key, as one
`secret`-class artifact with its own generations — never a single per-token record. The
device holds a subdirectory only for the applets it declares under `provision`, since
cryptid mints an applet's PINs precisely when it provisions that applet; the absence of a
subdirectory is the on-disk expression of the same fact the schema declares, and needs no
placeholder saying so. Provisioning is a wipe, so a policy change re-mints the whole
applet's secret as a new generation; rotating a PIN mints a new generation the same way,
without touching the applet. See [plugins.md](plugins.md#device-secrets),
[ADR-0054](adr/0054-applet-provisioning-is-declared-by-presence.md), and
[ADR-0057](adr/0057-device-secrets-are-per-applet-with-a-derived-per-device-materialization.md).

A **landing** — one credential's residence on one token — nests one level deeper than the
credential it lands, for the same reason and by the same rule:
`<class>/<type>/<credential>/<device>/<generation>/`. Its public half (a certificate, a
`.pub`) sits under `public/`; its stub, where the tool keeps one, sits under `private/`,
because a file a tool is pointed at in place of a private key travels wherever secrets travel
([ADR-0067](adr/0067-a-hardware-credentials-stub-is-secret-class.md)). A hardware credential
is therefore the case where `class` is not one value for the whole credential: each artifact
carries the class its producing plugin declares. Landings version independently of the
credential and of each other, so a token that was in a drawer during a rotation is simply a
landing at an older generation until it is next in hand. See
[ADR-0064](adr/0064-a-landing-is-a-first-class-artifact.md) and
[schema.md](schema.md#landing).

The operator-facing merge of those per-applet secrets — the `KEY=value` file replacing
legacy `yubicodes.env` — is a **materialization**, keyed by the device's own name rather
than any one applet's: `private/yubikey/<device-name>/<generation>/secrets.env`. It sits
in the same `<class>/<type>/<name>/<generation>/` shape a group's materialization does
(below), just under the device plugin's own subtree instead of a credential's, and it is
`secret`-class because it merges live PINs rather than public facts. Cryptid never reads
it back — a device secret is resolved from its own per-applet artifact, and this file
exists for a human to read. See
[ADR-0058](adr/0058-the-secrets-file-is-operator-facing-and-cryptid-never-reads-it-back.md).

Inside its own `<class>/<type>/` box, a plugin owns the specific filenames it produces.
Cryptid doesn't template or guess a plugin's internal structure; it only enforces the
box a plugin's artifacts live in and the versioning scheme layered on top of whatever
name the plugin picks. This isn't a loophole in the hand-writable invariant — a
plugin's artifact names are fixed and documented as part of that plugin's own spec, not
computed at runtime.

`schema/` is a directory, not a single file, even though nothing populates it beyond
`default.nix` yet: [ADR-0012](adr/0012-schema-is-a-nix-module-system-with-a-shared-base.md)
already commits the schema to a module-system shape, and a directory leaves room for a
plugin to colocate its own schema fragment later without a breaking migration.

The ISO's app home directory is just *one possible* root. Running cryptid elsewhere is a
matter of pointing it at a different root — `--home`, else `$CRYPTID_HOME`, else
`$XDG_STATE_HOME/cryptid` — which is what makes "runnable anywhere" true rather than
aspirational. The intended use remains the offline ISO, which sets one.

## Every artifact is a versioned, plugin-owned output

Every artifact cryptid manages is versioned, including derived and composed ones:
`recipients.txt` and `authorized_keys` are not exempt just because they're
reconstructable from other artifacts. They live under their owning plugin's path
(`public/age/`, `public/ssh/`) and get the same generation treatment as any credential.

Concretely, a group's materialization sits exactly where a credential's artifacts do, keyed
by the group's own declared name:

```
public/age/may-decrypt-my-files/20250714T093000@1/
├── recipients.txt
└── metadata
```

The group declares the filename (`output = "recipients.txt"`) and the class; the rest is
derived, from `materializedBy` and the layout rules above. A rebuild that would produce
identical bytes commits no generation and says so, which keeps the counter in lockstep with
real production events even though the downstream closure re-derives this file often
([ADR-0045](adr/0045-apply-re-derives-the-downstream-closure.md)).

Byte comparison is an optimisation, not the definition of currency, and it does not work
everywhere: an `age-encrypt` artifact is randomised ciphertext, so re-sealing never
reproduces bytes even when nothing changed. **Currency is judged by inputs' generations**,
which the artifact graph already records — the package-like model it has always been:
identical inputs mean an identical artifact by definition, whatever the bytes say. A
plugin whose output is not byte-stable therefore neither churns generations nor escapes
the rule; it is judged one level up. Randomised output is also still *reproducible* in
[ADR-0035](adr/0035-garbage-collection-keys-off-reproducibility-not-class.md)'s sense,
since every input can still be read.

Two identifiers travel with a generation, and they answer different questions:

- **`@N`** — the stable, operator-facing generation number, assigned once at creation
  and never reused. It's what a person types or says: "revoke `alice/laptop-age@2`."
- **A write-timestamp** — the physical detail of when that generation's file(s) were
  last written, in the legacy scripts' `20250714T093000` shape.

A generation exists only alongside an actual production event — a mint, a rotation, a
rebuild. Nothing forces `@1`, `@2`, `@3` to hold identical content at different times,
because cryptid never creates one without new material behind it — the counter and the
timestamp stay in lockstep with real events by construction, not by convention.

Generations belong to outputs, not to credentials. Each of a credential's artifacts carries
its own `@N` under its own path, and they advance at different rates: extending an expiry
signs a new *public* certificate and leaves the secret key at the generation it already
had, because expiry is carried by the certificate and the secret key is only the thing that
signs it. Rotation moves both, since new key material forces a new certificate. Read
`alice/laptop-age@2` as naming a generation of one artifact, never a version of the
credential as a whole.

There is no separate "current" pointer file. The newest write-timestamp among a
generation's files *is* current, discoverable the same way the legacy scripts read it:
by listing and sorting. A pointer would be one more hand-writable artifact to get
wrong, for no benefit Option A's directory-is-the-record approach (below) doesn't
already give for free.

Concretely, a generation is a directory named `<write-timestamp>@<N>` — timestamp first
so that `ls` sorts chronologically and current needs no parsing — holding the plugin's
own files plus the metadata file described under [Record keeping](#record-keeping):

```
public/pgp/alice/primary/20250714T093000@1/
├── cert.asc
└── metadata
```

See [ADR-0026](adr/0026-a-generation-is-a-directory-named-timestamp-then-number.md),
which also covers the staging directory the atomic commit renames into place and why the
next number comes from the directory rather than a counter file.

Cryptid, not the plugin, enforces this. A plugin answers "here is the artifact" with a
path; cryptid is the one that moves it into its versioned, class/type-correct home,
following the same build-in-a-temporary-area-then-commit sequence
[ADR-0011](adr/0011-irreversible-operations-commit-atomically.md) already established for
irreversible ones — a plugin never needs to know versioning exists.

> [!NOTE]
> This makes the app home directory conceptually a private, versioned artifact store —
> plugins realize outputs into it the way a build deposits outputs into a store — without
> being implemented as the Nix store itself. See
> [ADR-0015](adr/0015-app-home-directory-is-a-private-artifact-store-not-the-nix-store.md)
> for why that distinction matters.

## The vault is cryptid's responsibility

Cryptid manages the vault's lifecycle, as the legacy `vault-init` / `vault-open` /
`vault-close` scripts did. The vault is part of cryptid's state, not an external
precondition.

### Backend interface

```
init    — create a new container
open    — make private/ available
close   — tear down, flush, ensure nothing is left decrypted
status  — is it open? where? what backend?
rekey   — change the unlock passphrase without touching contents
```

`destroy` isn't part of this interface: deleting `vault.img`/`vault.age` is an
operation on a file, not on the vault abstraction, and needs no backend-specific
behavior to hide behind a verb.

Defining this interface at all has value beyond backend choice: it forces the
application to stop assuming a mountpoint exists, which is precisely the assumption
tangled through the legacy scripts' constants.

### Backend selection

Which backend a given app home directory uses is a global schema field,
`vault.provider` — a property of this deployment, not of any credential. Its concrete
shape (a string enum, or something closer to a Nix package) is [plugins.md](plugins.md)'s
call, since a backend is itself the kind of thing the plugin contract needs to describe.

### Backend candidates

Sizing is not a constraint — roughly 400 MB of partition is available after the ISO,
and the vault's actual contents are on the order of hundreds of kilobytes.

**LUKS file container** — the default.

```
cryptsetup luksFormat vault.img            # a file, not a partition
cryptsetup open vault.img cryptid-vault    # loop device attached automatically
mount /dev/mapper/cryptid-vault private/
```

Kernel-level, in-place, mature, `cryptsetup` is everywhere. Requires root, as the
legacy VeraCrypt-based approach did.

**age-encrypted tarball** — the recovery-optimized alternative.

Recovery is `age -d vault.age | tar x`. One pipeline. No loop devices, no
device-mapper, no root, no FUSE — it composes with a tool already in the stack instead
of adding a dependency.

> [!IMPORTANT]
> This backend must be passphrase-only, per the recovery invariant. age's passphrase
> mode uses an scrypt recipient, and age refuses to combine an scrypt recipient with any
> other recipient — passphrase mode is *inherently* exclusive, which happens to match
> the requirement exactly. Verify against the pinned version.

Whole-file rewrite on every close, no partial access. That risk is exactly what the
atomic, temp-area-then-commit write pattern above exists to cover.

Closing this backend is re-encryption, so it needs the passphrase, which `close` is not
given. The backend remembers the one its own `open` was handed; a process that did not
open the vault has nothing remembered and asks for the passphrase itself, the way `open`
would — see
[ADR-0028](adr/0028-sealing-a-vault-needs-the-passphrase-that-opened-it.md). That extra
prompt is a real operational difference from LUKS, whose `close` needs no secret at all.

**Decision:** LUKS is the default for its maturity; age stays live behind the same
interface, not as a fork in the road. Once open, a vault is just a folder path to the
rest of cryptid — mounted-LUKS and extracted-tarball are indistinguishable at that
point, and neither backend offers deniability, so there's no meaningful weakening in
choosing one over the other. A hypothetical future backend with a stronger property
(e.g. a hidden container) would be an operator policy choice on top of this floor, not
something cryptid's core assumes. See
[ADR-0014](adr/0014-vault-backend-is-a-pluggable-interface.md).

## Garbage collection

Retain the last N generations of a plugin's artifacts (5 is a reasonable default),
configurable per artifact class, with retired-but-still-referenced generations pinned —
an age key that existing ciphertext depends on must never be collected regardless of
age.

**INVARIANT: garbage collection may delete only what cryptid can rebuild.** Silent
deletion of irreplaceable material is the one thing this system exists to prevent, so the
test is reproducibility: an artifact may be pruned without confirmation exactly when every
input it was produced from can still be read at the moment it would need rebuilding.
Anything else requires an explicit, confirmed operation, no exceptions. Versioning is a
storage discipline, not an exemption from garbage collection.

Confidentiality class is the wrong axis for this, and an earlier version of this invariant
used it — reasoning that `secret` meant irreplaceable and `public` meant freely
regenerable. It fails in both directions. An imported tool keystore is `secret` and rebuilds
from vault key material on demand. A declared revocation certificate is `public` and cannot
be rebuilt once the key it revokes is gone, which is the exact circumstance it exists for;
pruning it silently would destroy the operator's only remaining way to retire the identity.
`secret` was standing in for "produced from an input that cannot be read again", and now
that the model states that property directly, GC keys off it directly. See
[artifact-model.md](artifact-model.md#the-only-question-worth-asking) and
[ADR-0035](adr/0035-garbage-collection-keys-off-reproducibility-not-class.md).

No prune command is designed here; the invariant above is state.md's whole
contribution. The command surface belongs with the rest of cryptid's tooling, not the
state model. Three constraints on it are the state model's, though, because they are
properties of the store rather than of a command:

- **Collection is operator-invoked, never automatic.** No verb prunes as a side effect of
  doing something else.
- **It is bounded**, by the retention policy above rather than by whatever the sweep
  happens to reach.
- **It never collects a current generation**, whatever the retention policy says and
  whatever ADR-0035 permits. Reproducible does not mean disposable, and the artifact the
  operator is using is not a cache entry.

Regenerating a *retired* generation is out of scope entirely: the inputs that produced it
have moved on, and an old artifact is not recoverable from a newer one any more than a
program is recoverable from source you deleted.

## Record keeping

Beyond raw files, something must record that `alice/laptop-age@2` corresponds to a
given public key, was created on a date, and was deployed to a given device.

### The directory is the record

Generations are the record; a small metadata file sits beside each generation's
material. No separate index — `ls` and `cat` explain everything, and nothing can desync
because there is no second copy to desync from.

That metadata file is named `metadata`, sits inside the generation's directory, and is
plain `key: value` lines a person edits correctly without a reference open. An unknown key
is refused rather than ignored. It is state-owned and deliberately minimal: a creation
timestamp
(redundant with the write-timestamp, kept explicit for grep-ability) and any deployment
target — which host or device a generation was pushed to, since that's not observable
from the credential material itself. Nothing else belongs there. A public key, a
purpose, an exposure tier are either derivable by `probe` or already declared in the
schema; recording them a second time here would just be a second source of truth for
something `verify` already reconciles.

**INVARIANT: the record is a cache, never the authority.** Per
[artifact-model.md](artifact-model.md#verify), a lost or wrong record is recoverable by
observation — `verify` heals it.

### On a journal, specifically

`principles.md` already rules on this: *a journal must never become authoritative,
because a journal is a format that requires interpretation.* An append-only journal of
credential lifecycle events (created, deployed, retired, revoked) is a real idea with
real value for querying and audit, but it stays exactly that: a cache, rebuildable from
the directory tree at any later date, never promoted to state cryptid depends on.
Nothing here adopts one — see [unplanned-feature-ideas.md](unplanned-feature-ideas.md)
for where the idea is parked, including the attestation-flavored version of it.

### Debug/operational logging is out of scope

If cryptid ever produces debug or operational log output, that output must be treated
as vault-confidential and stored under `private/`, since it may capture secret material
in transit. Beyond that guardrail, logging isn't part of the state model — it's an
implementation concern like any other software has, not a cryptid-specific
record-keeping decision.

## INVARIANT: tool state is derived and disposable

The legacy scripts wipe `GNUPGHOME` and re-import from the vault on every run rather
than persisting it. That's the correct instinct, and it generalizes to a law:

> `sq` cert stores, GnuPG homes, agent sockets, keystores — **all are derived
> artifacts**, rebuilt from the app home directory each session. Nothing may depend on
> tool state surviving.

Consequences:
- Tool state belongs on tmpfs, and its destruction is never a loss.
- "Import keys into the keystore" is not a setup chore; it's a *derived rule in the
  graph*, executed automatically like any other.
- This is what keeps the ISO read-only and the recovery story honest. If tool state
  mattered, recovery would depend on reproducing it.
- No operation may rely on a tool's implicit default home. Every invocation points at
  an explicit, ephemeral location. See [tooling.md](tooling.md).

## Export is a separate concern

Copying an artifact somewhere outside the app home directory — onto a USB drive, into
an email, wherever an operator actually needs it — is not part of generation or
versioning. It's opt-in per artifact, and cryptid's only involvement is exposing a
place for the operator to say where a given artifact's current generation should be
copied. Bundling, transforming, or encrypting that copy for a specific destination is
the exporter's job, not cryptid's — and an exporter may not even be a cryptid plugin;
it may be an entirely separate program that only reads the schema and the app home
directory, same as any other consumer no-lock-in already allows.

The concrete schema shape for declaring an export destination (a candidate:
`extension.<name>`, a namespace for data cryptid itself doesn't interpret but still
validates the presence of unrecognized keys around) is left to
[plugins.md](plugins.md), where export gets designed as an actual consumer rather than
speculatively.

## Open questions

- **OPEN, surfaced by building the generation store:** where a generation's *retired*
  mark lives. [artifact-model.md](artifact-model.md#generations) has derived artifacts
  consume "all generations not marked retired", and nothing on disk carries that mark
  yet. The metadata file above is deliberately two fields, so a third one is a decision
  rather than an oversight, and the alternative — deriving retirement from the credential
  material itself, as a PGP revocation is observable but an age recipient's retirement is
  not — is not uniformly available. Nothing is built here; retention takes a pinned set
  from its caller in the meantime. Settle it when rotation is designed, since rotation is
  what first produces a retired generation.

  Now load-bearing rather than theoretical: `recipients.txt` is the first artifact that
  consumes a *set*, and with no mark to read it consumes the current generation of each
  member only. That is narrower than
  [artifact-model.md](artifact-model.md#generations) promises and deliberately so — the
  alternative, treating an absent mark as "nothing is retired", makes the recipients file
  grow without bound and keeps rotated-out material a valid recipient forever. Wrong in the
  safe direction, and visibly.

- **SETTLED, carried forward from schema.md and 05-schema:** host-material sealing is
  cryptid's, as the `age` plugin's `age-encrypt` mechanism
  ([ADR-0071](adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md)).
  Its artifact lands at `private/age/<output-name>/<generation>/sealed.age` — under the
  *producing* plugin's subtree, `age`, even though the material inside it is PGP, because
  the layout rule keys off the plugin that owns the artifact and one rule beats a special
  case. The filename is the plugin's, not the operator's: nothing external expects a
  particular name here, and the name that matters to a deployment is chosen where the
  artifact is projected.
