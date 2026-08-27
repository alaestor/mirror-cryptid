# Threat Model

## Surface

**Owns:** the asset inventory, adversaries in and out of scope, accepted risks, the
recovery invariant, and the classification vocabulary (confidentiality classes and
exposure tiers) that other docs reference.

**Defers:** which specific credentials exist → [protocol.md](protocol.md).
How classification is enforced → [artifact-model.md](artifact-model.md) and
[state.md](state.md). Vault backend choice and its failure modes → [state.md](state.md)
and [plugins.md](plugins.md).

---

## Assets

Ordered by consequence of loss.

| Asset | Compromise means | Loss means |
|---|---|---|
| Vault passphrase | Everything below is exposed | Everything below is unrecoverable |
| PGP primary key | Attacker becomes the identity | Identity must be rebuilt from scratch, web of trust reset |
| age break-glass key | Attacker reads all encrypted-at-rest data | Data encrypted only to a lost token is gone |
| PGP subkeys (card) | Attacker signs/decrypts until revoked | Replaceable — re-provision and publish |
| SSH credentials | Attacker authenticates to hosts until removed | Replaceable — re-provision and push pubkey |
| Host signing subkey | Attacker signs as the host | Replaceable |
| Public material (certs, pubkeys, recipients) | No confidentiality impact | Recoverable if secret material survives |

The asymmetry in the last two columns is the whole basis of the backup policy in
[protocol.md](protocol.md): **back up capability, not credentials.**

## Adversaries in scope

- **Remote attacker on a daily-driver host.** Assumed to eventually happen. This is the
  primary reason for hardware-backed, non-exportable credentials: a compromised laptop
  should not yield reusable key material.
- **Infostealer malware, or theft of whatever holds the app home directory.** Has the
  vault, lacks the passphrase.
- **Loss or destruction of the media holding the app home directory.** Fire, water,
  misplacement. Availability threat, not a confidentiality one.
- **Operator error.** Overwriting key material, deploying the wrong key, failing to revoke.
  Historically the most likely failure. Much of the architecture is aimed here.

## Adversaries explicitly out of scope

- **Coercion.** The $5 wrench beats good encryption, and wrenches are cheap while
  supercomputers are not. No plausible deniability, no hidden volumes, no duress keys.
- **A targeted, well-resourced state adversary.**
- **Supply chain and firmware.** We trust the YubiKey, `cryptsetup`/`age`, the Sequoia
  stack, and nixpkgs. No attestation chain is maintained beyond what the token offers.
- **Protocol secrecy.** Cryptid's design is public and published. Security rests on the
  passphrase and the token, not on anyone's ignorance of the design.

## INVARIANT: the recovery floor

> Recovery from total disaster requires exactly two things: **the passphrase** and
> **a copy of the app home directory**. Nothing else — any copy with an intact vault
> and passphrase satisfies this, not a specific enrolled device.

Consequences that constrain design elsewhere:

- No keyfiles, no detached headers, no second factor to open the vault.
- No dependency on a network service, a password manager, or a second device.
- No dependency on Nix — see [tooling.md](tooling.md). A future recovery must be possible
  with stock tools and the written procedure carried inside the app home directory.
- If the vault backend is `age`, it must be **passphrase-only**, not "passphrase or token."

## INVARIANT: the unmanaged root

The vault's unlock secret is the root of the entire tree and is the one secret cryptid can
never manage, rotate, or back up for you. The schema should acknowledge it exists — so it
is documented rather than merely assumed — while making no attempt to control it.

## Classification vocabulary

Referenced throughout the other docs.

### Confidentiality class

Every artifact is exactly one of:

- **`secret`** — must reside inside the encrypted vault. Private key material,
  break-glass keys, PINs and reset codes.
- **`public`** — may reside in the plaintext state of the app home directory.
  Certificates, public keys, merged recipient files.

This is enforceable: *a secret artifact appearing outside the vault is a verify failure.*
Today this is a path convention scattered across the scripts, which makes it a bug waiting
to happen. Declaring it makes the worst possible mistake mechanically detectable.

A revocation certificate is the worked example of why this is a declaration rather than
something cryptid infers. It is not implicit: one exists only where the operator has
declared an output for it, and that declaration answers `class` explicitly, because
neither answer is mechanically correct.

`public` is the usual choice, and the reasoning behind it is a policy judgement about which
failure the operator would rather live with. A revocation certificate an attacker obtains
is a real availability attack — OpenPGP revocation is monotonic, so anyone holding the file
can retire the identity permanently and nobody can undo it. That is recoverable in the
sense that matters: a new identity can be built and re-attested. Being unable to revoke is
not. Kept `public`, the certificate stays usable when the vault's contents are unreachable
but the medium survives — a forgotten passphrase, a corrupt container — and, more to the
point, usable by someone who is not the operator: an estate, a colleague, anyone who must
retire the identity after the only person who knew the passphrase is gone. Kept `secret`,
it is close to inert, since anyone who can open the vault can reach the primary key and
revoke directly.

That trade is the operator's to make, not cryptid's to assume, per
[principles.md](principles.md)'s "rules may resolve, not decide". Cryptid holds no opinion
about whether a revocation certificate ought to exist, and never warns about its absence,
any more than it warns about a credential the operator chose not to declare. Once one *is*
declared, its absence is ordinary declared-vs-observed drift and `verify` reports it like
anything else.

### Exposure tier

Describes how reachable a credential's private material is:

- **`offline`** — exists only inside the vault, on an air-gapped machine. The PGP primary.
- **`hardware`** — lives on the token, non-exportable, requires PIN and usually touch.
- **`host-resident`** — a private key file on a networked machine. Convenient, and the
  weakest tier. Host signing subkeys land here.

The tier is not decoration: policies key off it. "A host-resident key may never be a
member of the group that authorizes infrastructure changes" is a checkable rule; "remember
not to do that" is not.

## Accepted risks

- **RISK: vault metadata corruption.** The vault's unlock metadata (e.g. a LUKS header) is
  small, critical, and its loss is unrecoverable, regardless of backend. Passphrase-plus-
  app-home does not cover it; mitigation is backend-specific — see
  [state.md](state.md)/[plugins.md](plugins.md). Recorded here so it's understood to be a
  deliberate choice rather than an oversight.
- **RISK: coercion.** See above. Accepted without mitigation.
- **RISK: plaintext exposure during operation.** While the vault is open, secret material
  is readable by anything running as the operator. Mitigated by recommending an
  offline, ephemeral, trusted environment for vault-open operations, short sessions, and
  keeping derived tool state on tmpfs — full operational guidance belongs in a top-level
  usage guide cryptid should advertise up front (not yet written; today this is a
  placeholder pointer, to be filled in later).
- **RISK: the vault passphrase in the environment.** `CRYPTID_VAULT_PASSPHRASE` is an
  operator-supplied convenience for the operator who opens the vault, inspects `private/`,
  and closes it across separate invocations. Where it is exported, the passphrase is
  readable in `/proc/<pid>/environ` by anything running as the operator, is inherited by
  every tool cryptid spawns — `age`, `sq`, `ykman` — and lands in shell history if it is
  typed inline rather than read from a prompt into an exported variable. Accepted rather
  than solved: the alternative is an unclosable vault for that operator, and cryptid
  persists nothing itself
  ([ADR-0028](adr/0028-sealing-a-vault-needs-the-passphrase-that-opened-it.md)). Unset is
  the default and prompts as before.
- **RISK: `RECOVERY.md` staleness.** Hand edits to the app home directory made outside
  cryptid — which no-lock-in requires to keep working — aren't reflected until the next
  state-mutating cryptid invocation regenerates it. Accepted rather than solved: detecting
  the drift would require cryptid to notice hand edits it's supposed to tolerate.
- **OPEN: token loss without revocation.** If a token is lost rather than known-compromised,
  how quickly must revocation happen, and is the pre-generated revocation certificate
  sufficient for every credential type? Resolve in [protocol.md](protocol.md).
