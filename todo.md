This is a stack. Items are taken from the top and deleted from the list when the task is committed. Sorting is best-effort and may change to reflect implementation facts or mere convenience.

# Tasks

- Operator-run air-gapped migration remains. Follow [`docs/offline-migration.md`](docs/offline-migration.md)
  only after reviewing source fingerprints, backups, the single-new-primary schema,
  LUKS storage, SSH askpass support, and the destructive reset checkpoint. Do not
  access production material or reset either token during development. Preserve primary serial `27413718` throughout
  cutover; only secondary serial `33205814` may enter Cryptid's provisioning scope.

- Cut over with both tokens available. Prove the new SSH path before removing old authorization;
  re-encrypt each age ciphertext for the new resident recipient (`type = "tag"`) and functional x25519
  break-glass recipient; retain historical PGP decryption material. Whole-schema `proof` and
  `verify`, public fingerprint comparison, independent recovery, and the documented rollback
  point must pass before retiring the old token. Under `type = "tag"`, the legacy post-quantum
  age break-glass key is not working recovery material.

- Prepare the bootable USB with the self-contained ignored production declaration,
  reviewed helper and legacy-vault scripts, copied public comparison files, and a pinned
  toolchain. The new Cryptid home is expected at `/persist/cryptid`; confirm its mount,
  free space, and a disposable LUKS init/open/close/reopen smoke test before opening either
  production vault. The legacy mount location comes from the operator's open script, not an assumed
  `/vault` path.
