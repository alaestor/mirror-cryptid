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

**Rule**:
Declares the inputs it consumes, the artifacts it outputs, what human/hardware interaction
it requires, and whether it's derived or generative. The unit plugins implement.

**Derived artifact**:
Deterministic, reproducible from its inputs, freely regenerable — a cache miss, not a
decision. Contrast [[Generative artifact]].

**Generative artifact**:
Random, irreversible, requiring hardware and human consent to produce. Missing one is a
decision the system must ask about, never silently resolve. Committed atomically: built in
a temporary area, written into state only after the plugin's `proof` step succeeds (where
implemented).

**Generation**:
One immutable, dated instance of a logical artifact's name (`alice/laptop-age@2`),
created only alongside an actual generative or rebuild event — cryptid never produces
two generations with identical content. Rotation appends a generation; nothing is
overwritten. Cryptid's own bookkeeping about a generation is never destructive by
choice — where the underlying credential type is itself physically destructive to
rotate (e.g. overwriting a hardware token's resident-key slot), that's a property of the
hardware, not a cryptid design decision. See [state.md](docs/state.md) for the on-disk
`@N`/write-timestamp mechanics.

**Export**:
Copying an artifact's current generation out of the app home directory to an
operator-specified destination — separate from generation and versioning, opt-in per
artifact, and outside cryptid core's concern once the copy is made. May be performed by
a dedicated plugin or by an entirely separate program that only reads cryptid's schema
and app home directory.
_Avoid_: bundling (early, looser name for the same idea)

**Group**:
A named set of credentials interchangeable for some purpose (e.g. `may-decrypt-my-files`),
materialized into a derived artifact (a merged `recipients.txt`). Cross-credential
invariants — algorithm compatibility, exposure-tier policy — are checked against a group's
membership, not tracked per-pair.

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
verify's structural diff. Optional per plugin, costs a hardware touch so it's deliberately
invoked rather than automatic, and is purely ephemeral: no recorded outcome.

> **Note:** "cryptid protocol" (an operator's own deployment policy — e.g. a specific
> choice of cloneable USB plus ephemeral NixOS) and "cryptid host" (a bootable live-USB
> project that consumes this app) are historical/adjacent naming from the legacy scripts.
> Neither is modeled here — this repo is only the app. See `docs/brainstorming/README.md`
> Background for the full history.
