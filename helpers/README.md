# Operator and Test Helpers

Standalone Bash scripts bundled with Cryptid (installed in `.#ceremony` as `cryptid-fido-askpass`, `cryptid-legacy-migration`, and `cryptid-reset-secondary-applets`):

- `fido-askpass.sh` — `SSH_ASKPASS` helper for PIN-verified FIDO2 operations. Refuses non-PIN requests, reads silently from `/dev/tty` without leaking prompts to stdout, and restores terminal state on exit or signal. Set `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force`, and a non-empty `DISPLAY` placeholder on headless terminals.
- `legacy-migration.sh` — imports pre-existing credentials into a mounted Cryptid app home (`HOME/private` must be a mountpoint; refuses existing destinations and never opens/closes vaults, touches hardware, or runs `apply`):
  - `import-pgp-primary HOME SOURCE_VAULT SOURCE_PUBLIC` — imports the latest timestamped OpenPGP secret export after matching its primary fingerprint against the latest public certificate under `SOURCE_PUBLIC/pgp-cert/`, stripping all subkeys.
  - `import-ssh-breakglass HOME SOURCE_VAULT SOURCE_PUBLIC` — imports the latest legacy `ed25519` SSH private key after verifying it against `SOURCE_PUBLIC/breakglass/` (refuses non-`ssh-ed25519` keys).
  - Target credential names can be overridden via `CRYPTID_MIGRATION_PGP_PRIMARY` and `CRYPTID_MIGRATION_SSH_BG`.
- `reset-secondary-applets.sh SERIAL` — interactive checkpoint script that verifies `SERIAL` is the sole attached YubiKey, requires an exact typed confirmation phrase, and resets FIDO2/U2F, PIV, and OpenPGP while leaving OTP, OATH, USB, and NFC untouched. Stops immediately on error.
- `seed-synthetic-migration.sh` and `check-synthetic-migration.sh` — synthetic test hooks invoked by `nix run .#migration-simulated` and `checks.migration-vm` (`CRYPTID_SIMULATION_SYNTHETIC=1`). By default (`CRYPTID_MIGRATION_IMPORT_SSH_BG=0`) they import a synthetic OpenPGP primary and verify a freshly minted `ssh-mldsa44-ed25519` key; setting `CRYPTID_MIGRATION_IMPORT_SSH_BG=1` exercises legacy `ed25519` SSH import instead.
