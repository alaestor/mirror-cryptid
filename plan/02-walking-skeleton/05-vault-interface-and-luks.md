---
tags:
  - type/plan/task
  - scope/core/vault
status: todo
spec: []
blocked-by:
  - "[[plan/02-walking-skeleton/04-app-home-and-generations]]"
---

The vault backend interface, and LUKS as its first implementation. The vault is part of
cryptid's state, not an external precondition — cryptid manages its lifecycle as the
legacy `vault-init`/`vault-open`/`vault-close` scripts did. See
[state.md](../../docs/state.md#the-vault-is-cryptids-responsibility) and
[ADR-0014](../../docs/adr/0014-vault-backend-is-a-pluggable-interface.md).

Verbs are `init`, `open`, `close`, `status`, `rekey`, and every backend implements exactly
that set — variation lives underneath the verbs, never in which verbs exist. `destroy` is
deliberately absent: deleting `vault.img` is an operation on a file, not on the vault
abstraction.

Defining the interface has value beyond backend choice. It forces the application to stop
assuming a mountpoint exists, which is precisely the assumption tangled through the legacy
scripts' `constants.nix`. Once open, a vault is just a folder path to the rest of cryptid.

> [!CAUTION]
> **Passphrase-only unlock.** No keyfiles, no hardware token, no detached header, no
> second factor. This is the recovery floor from
> [threat-model.md](../../docs/threat-model.md#invariant-the-recovery-floor) and it is not
> negotiable for convenience.

> [!NOTE]
> **RISK, accepted not solved:** the vault's unlock metadata (a LUKS header here) is small,
> critical, and its loss is unrecoverable. Passphrase-plus-app-home does not cover it.
> Mitigation is backend-specific and deliberately not designed; make sure the failure mode
> is legible when it happens rather than silently confusing.

# Tasks
- [ ] Backend interface: `init`, `open`, `close`, `status`, `rekey`
- [ ] LUKS file container implementation (`luksFormat`, loop-attached `open`, mount)
- [ ] Passphrase-only enforced, with no path that accepts a keyfile
- [ ] `close` provably leaves nothing decrypted
- [ ] No mountpoint assumption anywhere above the backend
