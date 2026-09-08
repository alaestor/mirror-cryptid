# State

## Surface

**Owns:** the on-disk layout, the vault backend abstraction, versioning and garbage
collection, record keeping, and the disposability of tool state.

**Defers:** what artifacts *are* → [artifact-model.md](artifact-model.md). Which specific
tools → [tooling.md](tooling.md). Classification rules →
[threat-model.md](threat-model.md).

---

## INVARIANT: all state lives in one place

> Cryptid keeps no state outside the persistent partition, and everything is recoverable
> from that partition alone.

The ISO is read-only by design. Only the persistent partition is writable. Nothing in
`$HOME`, nothing in `/etc`, nothing that survives only in RAM.

## INVARIANT: state is hand-writable

Per [principles.md](principles.md), cryptid must not be required to work with cryptid's
state. Applied to layout:

- Plain files, obvious names, no index, no database, no binary formats.
- Manually creating a correctly-named datetime-versioned file and dropping it in the right
  directory must work exactly as if cryptid had produced it — this is how the legacy
  scripts behaved, and it is the standard.
- Cryptid reads the filesystem as it finds it, and produces nothing it could not also
  accept from a human.
- Every file's meaning is apparent from its path plus `cat`.

## It's just a folder

From cryptid's perspective the persistent partition is **a root directory** containing a
plaintext portion and an encrypted portion:

```
root/
├── public/          # plaintext by design
│   ├── certs/
│   ├── revocations/
│   ├── merged-age/recipients.txt
│   ├── merged-ssh/authorized_keys
│   └── schema-snapshot/
├── vault.img        # or vault.age — the encrypted container
├── private/         # mountpoint/extraction point; exists only while unlocked
└── RECOVERY.md      # manual procedure, plaintext, always readable
```

Everything in the schema addresses paths relative to `root`. Each artifact's
confidentiality class decides which subtree it lands in, and that placement is verified
rather than assumed.

Consequences:
- The ISO's persistent partition is just *one possible* root. Running cryptid elsewhere is
  a matter of pointing it at a different root — which is what makes "runnable anywhere"
  true rather than aspirational. (The intended use remains the offline ISO.)
- The paths currently smeared across `constants.nix` become schema-relative and derived.

## The vault is cryptid's responsibility

Cryptid manages the vault's lifecycle, as the legacy `vault-init` / `vault-open` /
`vault-close` scripts did. The vault is part of cryptid's state, not an external
precondition.

### Backend interface

The container is **a mechanism behind an interface**, not a hardcoded assumption:

```
init    — create a new container
open    — make private/ available
close   — tear down, flush, ensure nothing is left decrypted
status  — is it open? where? what backend?
```

Defining this interface first has value beyond backend choice: it forces the application
to stop assuming a mountpoint exists, which is precisely the assumption tangled through
the legacy constants.

### Backend candidates

Sizing is not a constraint — roughly 400 MB of partition is available after the ISO, and
the vault's actual contents are on the order of hundreds of kilobytes.

**LUKS file container** — the conservative default.

```
cryptsetup luksFormat vault.img            # a file, not a partition
cryptsetup open vault.img cryptid-vault    # loop device attached automatically
mount /dev/mapper/cryptid-vault private/
```

Kernel-level, in-place, mature, `cryptsetup` is everywhere. Fixed extent and a ~16 MiB
LUKS2 header — both irrelevant at this scale. Requires root, as VeraCrypt did.

**age-encrypted tarball** — the recovery-optimized option.

Recovery is `age -d vault.age | tar x`. One pipeline. No loop devices, no device-mapper,
no root, no FUSE. It composes with a tool already in the stack instead of adding a
dependency, and it is a materially stronger recovery story than LUKS.

> [!IMPORTANT]
> If this backend is chosen it **must be passphrase-only**, per the recovery invariant.
> age's passphrase mode uses an scrypt recipient, and age refuses to combine an scrypt
> recipient with any other recipient — so passphrase mode is *inherently* exclusive. That
> constraint happens to match the requirement exactly. Verify against the pinned version.

Cost: whole-file rewrite on every close, no partial access, and a crash mid-close could
otherwise lose the vault. That last risk is handled by the versioning scheme below, which
makes writes atomic by construction and is wanted anyway.

**Decision:** LUKS as default for maturity; the age backend stays live behind the same
interface. Not a fork in the road, given the abstraction.

- **OPEN:** does an `age` vault backend meaningfully weaken anything, given that the same
  passphrase protects both and neither offers deniability?

## Versioning

The legacy scripts prefixed filenames with datetimes and never overwrote anything. That
instinct is correct and generalizes: **generative artifacts are never overwritten, only
superseded.**

```
private/pgp/pgp.key.asc.20250601T120000
private/pgp/pgp.key.asc.20250714T093000   ← newest
```

Properties this gives for free:
- **Atomic writes.** Write a new timestamped file, then swap the pointer. Never mutate in
  place. This is what makes the age-tarball backend safe against mid-close crashes.
- **Rollback.** A botched rotation is recoverable by reading an older generation.
- **History.** The filesystem *is* an audit trail.

**Garbage collection:** retain the last N generations (5 is a reasonable default),
configurable per artifact class, with retired-but-still-referenced generations pinned —
an age key that existing ciphertext depends on must never be collected regardless of age.

- **OPEN:** does GC ever delete `secret` material automatically? Leaning no: require an
  explicit, confirmed operation. Silent deletion of key material is the one thing this
  system exists to prevent.

## Record keeping

Beyond raw files, something must record that `alice/laptop-age@2` corresponds to a given
public key, was created on a date, and was deployed to a given device.

### Option A: the directory *is* the record

Generations are directories; metadata lives beside the material in small files. No
separate index. Maximally recoverable — `ls` and `cat` explain everything, and nothing can
desync because there is no second copy.

Weak at: querying ("which credentials expire within 30 days?"), and cross-artifact
relationships.

### Option B: an append-only journal

Events appended to a log: created, deployed, retired, revoked. The directory holds
material; the journal holds history.

Stronger at querying and audit. Append-only means it is safe to clone and sync, with no
partial writes clobbering history. It is a formalization of what the datetime scheme is
already gesturing at, rather than a new concept.

Weak at: it is a second source of truth, and second sources of truth desync.

### Recommendation

Start with **Option A**, since the artifact model already makes the record a cache rather
than an authority — every plugin implements `probe`, and `verify` is a three-way diff, so
a lost or wrong record is recoverable by observation.

Adopt a journal only when a concrete query demands it. The most likely trigger is expiry
reporting across many credentials; if that turns out to be the only one, it can be a
derived index rebuilt from the directory on demand — a *cache*, explicitly, with no
authority and no desync risk.

> [!IMPORTANT]
> If a journal is ever adopted, it **must never become authoritative**. A journal is a
> format that requires interpretation to make sense of, which puts it in tension with the
> no-lock-in invariant. It may be a cache; it may not be the truth.

> [!NOTE]
> Journal skepticism is warranted. The value is real but not urgent, and the cost —
> a second thing that can be wrong — is paid immediately. Deferring costs nothing because
> a journal can be reconstructed from an append-only directory tree at any later date.

## INVARIANT: tool state is derived and disposable

The legacy scripts wipe `GNUPGHOME` and re-import from the vault on every run rather than
persisting it. That is the correct instinct and generalizes to a law:

> `sq` cert stores, GnuPG homes, agent sockets, keystores — **all are derived artifacts**,
> rebuilt from the persistent partition each session. Nothing may depend on tool state
> surviving.

Consequences:
- Tool state belongs on tmpfs, and its destruction is never a loss.
- "Import keys into the keystore" is not a setup chore; it is a *derived rule in the
  graph*, executed automatically like any other.
- This is what keeps the ISO read-only and the recovery story honest. If tool state
  mattered, recovery would depend on reproducing it.
- Corollary: no operation may rely on a tool's implicit default home. Every invocation
  points at an explicit, ephemeral location. See [tooling.md](tooling.md).
