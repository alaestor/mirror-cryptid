---
tags:
  - type/plan/task
  - scope/core/vault
status: done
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
- [x] Backend interface: `init`, `open`, `close`, `status`, `rekey` -- `cryptid.vault`, an
      ABC whose abstract method set is asserted to be exactly those five. A backend runs
      inside core rather than as a subprocess
      ([ADR-0027](../../docs/adr/0027-a-vault-backend-runs-inside-core-not-as-a-subprocess.md)),
      because the unlock passphrase should not cross a process boundary.
- [x] LUKS file container implementation (`luksFormat`, loop-attached `open`, mount) --
      `cryptid.luks`. `mkfs.ext4`, `mount`, and `umount` joined the pinned toolchain; a
      container with no filesystem in it is not a vault.
- [x] Passphrase-only enforced, with no path that accepts a keyfile -- the passphrase
      reaches `cryptsetup` on stdin via `--key-file -` and never through argv. Verified
      against the pinned version: those bytes are taken as typed, so a trailing newline
      produces key material the interactive prompt will never reproduce, which would have
      broken RECOVERY.md's instruction silently. Recorded in tooling.md.
- [x] `close` provably leaves nothing decrypted -- teardown re-reads the mount table and
      `/dev/mapper` afterwards and refuses to claim success otherwise, and it tears down a
      vault left attached but unmounted rather than ignoring it.
- [x] No mountpoint assumption anywhere above the backend -- `status` reports where
      `private/` is, and the backend is the only thing that knows a mount exists.

> [!CAUTION]
> The device path is **unexercised**: device-mapper and mount need root, which the
> development environment does not have, so `tests/test_vault.py` drives the backend
> against a fake kernel. What that pins is the argv and stdin contract, the refusals, and
> the teardown logic. The `cryptsetup` flag surface itself was verified by hand against
> the pinned binary. A real root-privileged `init`/`open`/`close`/`rekey` round trip is
> still owed, and `08-pgp-primary` is the first task that cannot proceed without one.
