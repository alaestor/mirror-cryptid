# Protocol

Successor to the legacy `cryptid-protocol.md`. Human-facing policy: **which credentials
exist, where they live, and why.** No tooling here.

## Surface

**Owns:** credential inventory, placement and backup policy, rotation cadence, the
rationale for each decision.

**Defers:** how any of it is expressed → [schema.md](schema.md). How any of it is
performed → [plugins.md](plugins.md). Why the threat model permits it →
[threat-model.md](threat-model.md).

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

## Credential inventory

### PGP

- **Primary key** — `offline`. Certify-only, never leaves the vault, used exclusively to
  issue and revoke subkeys and to extend expiry.
- **Card subkeys** (sign / encrypt / auth) — `hardware`, on the YubiKey OpenPGP applet.
  Not backed up; the primary can always mint replacements.
- **Host signing subkey(s)** — `host-resident`. One per host that must sign
  autonomously. Not backed up. Short expiry. See tier note below.
- **Revocation certificates** — `public`, pre-generated, stored outside the vault.

> [!IMPORTANT]
> A `host-resident` signing subkey is a materially weaker credential than a touch-required
> card subkey. It signs without human consent, on a networked machine. It should have a
> short lifetime, be individually revocable, and be excluded from any group that authorizes
> consequential action.

### age

- **Resident key** — `hardware` (PIV applet, via `age-plugin-yubikey`).
- **Break-glass key** — `secret`, private material in the vault. **Mandatory**, per the
  backup rule above.
- **Merged recipients file** — `public`. The union of active public keys. Everything
  encrypted at rest is encrypted to this set, which is what guarantees break-glass
  actually works.

### SSH

- **Resident key** — `hardware`, non-exportable.
- **Break-glass key** — `secret`, in the vault.
- **Merged `authorized_keys`** — `public`.

> [!NOTE]
> Under the backup rule, SSH break-glass is the one entry that is arguably unnecessary —
> SSH is authentication, and a lost SSH key can simply be replaced. It is retained
> deliberately; see the discussion below.

## On resident keys and break-glass

The question raised during design: *does distinct key material buy anything, versus simply
keeping one private key in the vault and copying it to the token?*

Analysis: both attack paths require **device plus passcode**. Compromising the token needs
the token and its PIN; compromising the break-glass key needs the USB and the passphrase.
Distinct key material does **not** improve confidentiality — the attacker's cost is the
same either way.

What it does buy is **independent revocability**:

- Same material: compromise of either copy means rotating *both*, everywhere.
- Distinct material: the resident key can be nullified immediately and independently, and
  the break-glass key remains untouched and usable during the response.

That is a real operational property, it is cheap, and it is the reason the existing
arrangement is being kept.

**Decision:** each resident key keeps a corresponding break-glass key with distinct
material. This is a *protocol* decision. The schema must be capable of expressing both
arrangements without being opinionated about either.

## Rotation and expiry

| Credential | Cadence | Operation |
|---|---|---|
| PGP primary | Never rotated; expiry extended | `extend` — produces a new certificate with a later expiry |
| PGP card subkeys | Rotated on schedule or on compromise | `rotate` — revoke old, mint new, move to card |
| PGP host subkeys | Short lifetime, rotated frequently | `rotate` |
| age resident + break-glass | On schedule or on compromise | `rotate` — both, together |
| SSH resident + break-glass | On schedule or on compromise | `rotate` — both, together |

Rotation **never destroys history**. Old generations are retained and marked retired so
that existing ciphertext stays readable and audit history stays intact. See
[artifact-model.md](artifact-model.md) on generations.

## Known gaps

State of the current deployment, to be rectified by this rewrite.

### The age break-glass key is non-functional

The existing age break-glass key was generated as **post-quantum**, while
`age-plugin-yubikey` supports only conventional recipients. The two cannot be used as
recipients in the same encryption operation.

Consequence: **there is effectively no working age break-glass key right now.** Data
encrypted to the resident key is not recoverable if the token is lost — the exact failure
the break-glass key exists to prevent, and the one place where the backup policy above
says availability is genuinely required.

Rectifying this is the highest-priority concrete task in the rewrite. Options:

1. Generate a conventional break-glass key compatible with the resident key. Simplest,
   and restores the intended property immediately.
2. Keep post-quantum break-glass and stop relying on multi-recipient composition —
   encrypt separately for each. Doubles the ciphertext and the bookkeeping.
3. Reassess whether post-quantum is wanted here at all, given the threat model explicitly
   excludes well-resourced adversaries.

Leaning toward (1), with (3) as the reasoning: a working break-glass key defends against
the failure mode actually in scope — token loss — whereas the post-quantum property
defends against an adversary the threat model already declines to defend against.

> [!NOTE]
> This gap persisted unnoticed because nothing was in a position to check it. Under the
> new design it is a group policy violation caught at evaluation time — see
> [schema.md](schema.md#algorithm-compatibility). It is a good validation of the group
> construct, and a reminder that the system's real adversary is operator error.

## Open questions

- **OPEN:** Retire SSH break-glass? The backup rule says it is unnecessary. Retained for
  now out of conservatism, but it costs a credential to maintain and lowers the ceiling
  for no availability gain that has been articulated.
- **OPEN:** Expiry policy for host signing subkeys. The legacy constant was 13 months for
  all subkeys; host-resident keys plausibly want something much shorter, which trades
  security for rotation toil.
- **OPEN:** Multiple tokens. The design currently assumes one YubiKey. A second token as a
  spare would change the availability calculus for `hardware` credentials substantially —
  possibly eliminating the case for break-glass entirely.
- **OPEN:** Should post-quantum recipients be part of the protocol at all? See known gaps
  above. Currently leaning no, on threat-model grounds.
- **OPEN:** Does the operator's identity span multiple *identities* (personal, work), or is
  there exactly one? This decides whether the schema needs an identity dimension at all.
