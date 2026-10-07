This is a stack. Items are taken from the top and deleted from the list when the task is committed. Sorting is best-effort and may change to reflect implementation facts or mere convenience.

# Tasks

- Prepare an offline legacy migration, rehearsed only with synthetic material here. Promote the
  secondary YubiKey (serial `33205814`) to primary after an explicitly approved reset of its
  disposable test applets. Keep the legacy primary token intact throughout cutover. Import the
  file-backed PGP certification key and SSH break-glass key; generate new PGP subkeys, resident
  age and SSH keys, an SSH CA, and a functional x25519 age break-glass key under Cryptid. Do not
  import the old post-quantum age break-glass key as working recovery material. The old age key
  has immutable touch-always policy; keep it on the old token for decryption during transition,
  not as a landing on the new token.

- Build narrow, operator-run scripts outside Cryptid core for the exact legacy source files and
  secondary-token applet reset. Do not access production keys or run the reset while developing.
  Validate filenames, public/private matches, PGP fingerprint preservation, target generations,
  and refusal on missing or conflicting input. Rehearse with disposable keys and a fake `ykman`.
  The air-gapped operator must review each destructive action and stop on any mismatch.

- Plan cutover with both tokens available: add and prove the new SSH key before removing the old
  authorization; decrypt and re-encrypt age ciphertext for the new recipient plus functional
  break-glass; retain the old PGP decryption path until historical ciphertext is accounted for.
  Require whole-schema `proof` and `verify`, public fingerprint comparison, and a documented
  rollback point before retiring the old token. Host-held secrets can be re-collected if needed,
  but that is a fallback, not the migration procedure.
