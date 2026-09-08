# Threat Model

## Surface

**Owns:** the asset inventory, adversaries in and out of scope, accepted risks, the
recovery invariant, and the classification vocabulary (confidentiality classes and
exposure tiers) that other docs reference.

**Defers:** which specific credentials exist → [protocol.md](protocol.md).
How classification is enforced → [artifact-model.md](artifact-model.md) and
[state.md](state.md).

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
- **Opportunistic thief of the USB device.** Has the container, lacks the passphrase.
- **Loss or destruction of a device.** Fire, water, misplacement. Availability threat, not
  a confidentiality one.
- **Operator error.** Overwriting key material, deploying the wrong key, failing to revoke.
  Historically the most likely failure. Much of the architecture is aimed here.

## Adversaries explicitly out of scope

- **Coercion.** The $5 wrench beats good encryption, and wrenches are cheap while
  supercomputers are not. No plausible deniability, no hidden volumes, no duress keys.
- **A targeted, well-resourced state adversary.**
- **Supply chain and firmware.** We trust the YubiKey, `cryptsetup`/`age`, the Sequoia
  stack, and nixpkgs. No attestation chain is maintained beyond what the token offers.
- **Protocol secrecy.** The protocol is public and published. Security rests on the
  passphrase and the token, not on anyone's ignorance of the design.

## INVARIANT: the recovery floor

> Recovery from total disaster requires exactly two things: **the passphrase** and
> **the USB device**. Nothing else.

Consequences that constrain design elsewhere:

- No keyfiles, no detached headers, no second factor to open the vault.
- No dependency on a network service, a password manager, or a second device.
- No dependency on Nix — see [tooling.md](tooling.md). A future recovery must be possible
  with stock tools and the written procedure carried inside the device.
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
- **`public`** — may reside in the plaintext portion of the persistent partition.
  Certificates, public keys, revocation certificates, merged recipient files.

This is enforceable: *a secret artifact appearing outside the vault is a verify failure.*
Today this is a path convention scattered across the scripts, which makes it a bug waiting
to happen. Declaring it makes the worst possible mistake mechanically detectable.

> [!NOTE]
> Revocation certificates are deliberately `public`. They are useless to an attacker and
> priceless if the vault is destroyed.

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

- **RISK: container header corruption.** A LUKS header is small, critical, and its loss is
  unrecoverable. Passphrase-plus-USB does not cover it. Mitigated only by cloning the
  entire device for redundancy, which the backup strategy already calls for. Recorded here
  so it is understood to be a deliberate choice rather than an oversight.
- **RISK: coercion.** See above. Accepted without mitigation.
- **RISK: the live ISO is trusted.** It is built from a pinned nixpkgs and is read-only in
  use, but it is not reproducibly verified at boot time.
- **RISK: plaintext exposure during operation.** While the vault is open, secret material
  is readable by anything running as the operator. Mitigated by the offline host, short
  sessions, and keeping derived tool state on tmpfs.
- **OPEN: token loss without revocation.** If a token is lost rather than known-compromised,
  how quickly must revocation happen, and is the pre-generated revocation certificate
  sufficient for every credential type? Resolve in [protocol.md](protocol.md).
