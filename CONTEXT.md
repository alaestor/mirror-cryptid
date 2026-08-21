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

> **Note:** "cryptid protocol" (an operator's own deployment policy — e.g. a specific
> choice of cloneable USB plus ephemeral NixOS) and "cryptid host" (a bootable live-USB
> project that consumes this app) are historical/adjacent naming from the legacy scripts.
> Neither is modeled here — this repo is only the app. See `docs/brainstorming/README.md`
> Background for the full history.
