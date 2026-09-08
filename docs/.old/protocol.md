# Protocol

Successor to the legacy `cryptid-protocol.md`. Human-facing policy: **which credentials
exist, where they live, and why.** No tooling here.

## Surface

**Owns:** credential inventory, placement and backup policy, the rationale behind each
decision, and which decisions are protocol-level invariants versus per-deployment policy
the schema must let the operator declare.

**Defers:** the concrete schema fields for cadence, token identity, and algorithm choice →
[schema.md](schema.md). Enforcing algorithm compatibility and identity multiplicity →
[artifact-model.md](artifact-model.md). Hardware-token-naming mechanism →
[plugins.md](plugins.md).

---

## The forcing function

This redesign was triggered by a concrete need: **a second signing subkey so hosts can
sign on the operator's behalf without access to the YubiKey.**

That requirement breaks the assumption baked into the legacy scripts — one operator, one
token, one laptop. It is the design's first real test case, and every proposal in these
docs should be checked against it:

> *To add a signing subkey for a new host: what is declared, what commands run, how many
> touches are required, and which artifacts change?*

If the answer is "add four lines and run one workflow," the declarative approach has
earned its place. If the answer involves editing scripts, it has not.

## Core principle: back up capability, not credentials

A credential kept in two places has confidentiality `min(place₁, place₂)` and availability
`max(place₁, place₂)`. A backup **lowers the security ceiling and raises the recovery
floor**. It is a trade, not a free redundancy win, and should be made only where
availability is genuinely required.

This yields a clean rule:

| Purpose | Backup policy | Reasoning |
|---|---|---|
| **Encryption** (age, PGP decryption) | **Required.** Break-glass in vault. | Old ciphertext must remain readable after token loss. There is data to recover. |
| **Authentication / signing** (SSH, PGP sign/auth) | **None.** Hardware-only. | A lost signing key is *replaced*, not *restored*. Nothing to recover. The backup is the ability to re-provision. |
| **Identity** (PGP primary) | **Offline in vault**, plus pre-generated revocation certificates stored `public`. | Rebuilding an identity is expensive; revoking one must be possible even if the vault is gone. |

This is the *reasoning* an operator applies when declaring backup policy for a credential
in the schema — not a default cryptid applies silently. See
[ADR-0005](adr/0005-no-protocol-level-defaults.md).

## Credential inventory

### PGP

- **Primary key** — `offline`. Certify-only, never leaves the vault, used exclusively to
  issue and revoke subkeys and to extend expiry. May be more than one — see
  [Multiple identities](#multiple-identities).
- **Card subkeys** (sign / encrypt / auth) — on the YubiKey OpenPGP applet. Generated
  on-card, so `hardware` and not backed up; the primary can always mint replacements. Bound
  to a specific physical token — see [Hardware token identity](#hardware-token-identity).
  A subkey may instead be *copied* to a card from vault-resident material, which is a
  materially different credential and says so in its `exposure` — see
  [On generating versus copying](#on-generating-versus-copying).
- **Host signing subkey(s)** — `host-resident`. One per host that must sign
  autonomously. Not backed up. Short expiry, declared explicitly with no default. See
  tier note below.
- **Revocation certificates** — `public`, pre-generated, stored outside the vault.

> [!IMPORTANT]
> A `host-resident` signing subkey is a materially weaker credential than a touch-required
> card subkey. It signs without human consent, on a networked machine. It should have a
> short lifetime, be individually revocable, and be excluded from any group that authorizes
> consequential action.

### age

- **Resident key** — `hardware` (PIV applet, via `age-plugin-yubikey`). Whether it's a
  conventional or post-quantum key is a schema-declared parameter, not fixed by protocol.
- **Break-glass key** — `secret`, private material in the vault. **Mandatory**, per the
  backup rule above, and must use an algorithm compatible with the resident key it backs
  up — see [Algorithm choice is policy, compatibility is protocol](#algorithm-choice-is-policy-compatibility-is-protocol).
- **Merged recipients file** — `public`. The union of active public keys. Everything
  encrypted at rest is encrypted to this set, which is what guarantees break-glass
  actually works.

### SSH

- **Resident key** — `hardware`, non-exportable. Key type (RSA-4096, Ed25519, ...) is a
  schema-declared parameter.
- **Break-glass key** — `secret`, in the vault. Retained deliberately — see
  [On resident keys and break-glass](#on-resident-keys-and-break-glass).
- **Merged `authorized_keys`** — `public`.

## On resident keys and break-glass

The question raised during design: *does distinct key material buy anything, versus simply
keeping one private key in the vault and copying it to the token?*

Analysis: both attack paths require **device plus passcode**. Compromising the token needs
the token and its PIN; compromising the break-glass key needs the app home directory and
the passphrase. Distinct key material does **not** improve confidentiality — the
attacker's cost is the same either way.

What it does buy is **independent revocability**:

- Same material: compromise of either copy means rotating *both*, everywhere.
- Distinct material: the resident key can be nullified immediately and independently, and
  the break-glass key remains untouched and usable during the response.

That holds even for SSH, where the backup rule above would otherwise call break-glass
unnecessary: a lost token lets the operator break-glass in and revoke/rotate the resident
key immediately, without waiting on anything else. In practice this rarely matters — a
stolen token still requires its PIN, which locks out after repeated failures — but it's
cheap, deliberate defense-in-depth. See
[ADR-0008](adr/0008-ssh-breakglass-for-independent-revocability.md).

**Decision:** each resident key keeps a corresponding break-glass key with distinct
material. This is a *protocol* decision; the schema must be capable of expressing both
arrangements (shared or distinct material) without being opinionated about either, even
though this protocol picks distinct material as the policy in force.

## Rotation and expiry

Which *operation* applies is structural — a function of what a credential is, not a
per-deployment choice:

| Credential | Operation | Why |
|---|---|---|
| PGP primary | `extend` | Never rotated; identity is expensive to rebuild, so expiry is extended instead |
| PGP card subkeys | `rotate` | Replaceable; primary can always mint new ones |
| PGP host subkeys | `rotate` | Replaceable, short-lived by policy |
| age resident + break-glass | `rotate`, together | Distinct material rotated as a pair |
| SSH resident + break-glass | `rotate`, together | Distinct material rotated as a pair |

`extend` is a PGP-native operation on a PGP-native field — it extends the certificate's
`expiry`, which lives in the pgp plugin's `config`. It is not part of `rotationCadence`,
whose value is a bare duration and nothing else
([ADR-0033](adr/0033-rotation-cadence-is-a-flat-cryptid-scope-field.md)).

*When* — the cadence — is not a protocol value. It is declared explicitly per credential
in the schema, with **no default**: an operator who hasn't decided a cadence hasn't
finished declaring the credential. See [ADR-0005](adr/0005-no-protocol-level-defaults.md).

Rotating a credential that lives on more than one token does not require every token to be
present. The credential rotates; each landing goes stale and is brought forward when its
token is next in hand, since a backup token in a drawer is the arrangement this design wants
to encourage rather than penalise. A stale landing is reported, not silently tolerated — see
[artifact-model.md](artifact-model.md#landings).

Rotation **never destroys history**. Old generations are retained and marked retired so
that existing ciphertext stays readable and audit history stays intact. See
[artifact-model.md](artifact-model.md) on generations.

## Algorithm choice is policy, compatibility is protocol

Which algorithm a credential uses (SSH key type, whether age recipients are post-quantum)
is a schema-declared parameter per credential or plugin — the protocol takes no side. What
the protocol does require: **paired credentials sharing a recovery relationship (a
resident key and its break-glass key) must use compatible algorithms.** See
[ADR-0006](adr/0006-algorithm-choice-is-policy-compatibility-is-protocol.md).

### Known gaps

The existing age break-glass key was generated post-quantum while the resident key (via
`age-plugin-yubikey`) is conventional — an incompatible pair under the rule above, not a
referendum on post-quantum itself. Fix: regenerate the break-glass key as conventional to
match the resident key.

The mechanism is age's own, which is worth knowing before writing a check for it: age
constrains recipients with **stanza labels**, and a post-quantum stanza may not share a file
with an unlabeled one. So the failure is not silent ciphertext nobody can open — age refuses
to encrypt to the pair at all. `age-plugin-yubikey` is P-256 and emits no `postquantum`
label, so it can never be a recipient alongside one that does.

> [!NOTE]
> This gap persisted unnoticed because nothing was in a position to check it. Under the
> new design, incompatible pairing is caught by a plugin-defined `proof` round-trip — see
> [artifact-model.md](artifact-model.md#proof). A concrete example
> of exactly the failure class that check exists for: not "post-quantum is disallowed,"
> but "a mismatched pair is a bug," and a reminder that the system's real adversary is
> operator error.

## Multiple identities

The schema supports more than one identity as a natural consequence of the same
multiplicity every other credential type already has — no special-casing "the one
identity." See [ADR-0007](adr/0007-multiple-identities-are-first-class.md). An identity is
core's rather than the pgp plugin's, so this holds for every credential type and not only
for PGP, and it doubles as the operator's selector: naming one expands to the credentials
that declare it ([ADR-0039](adr/0039-identity-is-a-core-entity-and-a-selector.md)).

## On generating versus copying

A key can reach a token two ways, and the choice is the operator's rather than the protocol's:
generated on the card, where the material provably never existed anywhere else, or copied
there from material the vault holds. Copying does not disturb the original, and it is what
puts one credential on a second or third token.

**Copying makes a materially weaker credential**, by this document's own core principle: a
credential in two places has confidentiality `min(place₁, place₂)`. So a copied subkey is
`offline`, not `hardware`, and declares itself so. What it buys is the other half of that
same trade — recoverability, and the ability to hold the same identity on a backup token —
which is exactly the reasoning the [backup policy table](#core-principle-back-up-capability-not-credentials)
applies everywhere else. An encryption subkey is the case where paying it is usually right,
and a signing subkey the case where it usually is not.

The mechanism is a published recipe the operator names, `generate-on-card` or `copy-to-card`,
so the choice is visible in the declaration rather than inferred; see
[ADR-0065](adr/0065-origin-is-a-recipe-and-discoverability-is-a-parameter.md).

## Hardware token identity

A hardware credential names the physical token it lives on, and does so as a **landing** —
`landings.<credential>.<device>` — rather than as a field on the credential, because one
credential may live on more than one token and each residence carries facts of its own: the
slot, the touch policy, the fingerprint the token reports, and how far behind it has fallen.
The token's durable inventory (name, serial, purpose) is one record owned by the device
plugin, which the landing references by name. See
[ADR-0064](adr/0064-a-landing-is-a-first-class-artifact.md) and
[plugins.md](plugins.md#landing-a-credential-on-a-token).

## Resolved questions

- **Multiple tokens.** No protocol-level assumption about count. A second token would
  change the availability math for `hardware`-tier credentials, but isn't designed for
  until one is actually acquired. What the schema must support regardless: naming which
  physical token a credential is bound to (above).
- **Token loss without revocation.** Losing a token isn't automatically catastrophic —
  recoverability depends on the schema having an independent recovery path (break-glass,
  a second token). Revocation timing has no fixed SLA: the token still requires its PIN,
  so confidentiality doesn't degrade while revocation propagates, only trust availability
  does. Revocation *certificates* are a PGP-specific mechanism (the primary that would
  normally revoke is offline in the vault); SSH and age revoke by removing from the merged
  public file and rotating, already covered by the table above.
