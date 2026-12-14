This is a stack. Items are taken from the top and deleted from the list when the task is committed. Sorting is best-effort and may change to reflect implementation facts or mere convenience.

# Tasks

- Rehearse `age` `tagpq` (ML-KEM-768 + P-256, C2SP `piv-data` + Iris `0x5FC121` + RFC 9925 unsigned cert) on physical YubiKey `33205814` (disposable reset) before the air-gapped migration ceremony; `tagpq` has so far been exercised only on the hardware double.

- Prepare the bootable USB and run the air-gapped migration of YubiKey `33205814` following [`docs/offline-migration.md`](docs/offline-migration.md). Keep primary `27413718` intact and outside Cryptid's scope until all cutover and independent recovery checks pass.

- Track upstream OpenSSH `ssh-mldsa87-p384` (`ssh-mldsa87-p384-cert`, ML-DSA-87 + ECDSA NIST P-384 from `draft-ietf-sshm-composite-sigs-01`). Once a supporting OpenSSH release lands in nixpkgs (post-10.6p2), evaluate and adopt it in `plugin_ssh`, `selftest`, and the schema.
