# Offline migration helpers

These scripts are for the planned promotion of YubiKey `33205814`, not general Cryptid
commands. They must be reviewed and carried to the air-gapped machine by the operator.
Do not run them against the current primary token, `27413718`.

`legacy-migration.sh import-pgp-primary HOME LEGACY_VAULT LEGACY_PERSIST` imports the latest
legacy PGP secret export after checking its primary fingerprint against the latest
public certificate. It strips all old subkeys from the new primary artifact so
Cryptid can mint and identify new subkeys without ambiguity. The old export, its
subkeys, and its revocation certificate remain in the legacy files. Preserve those
files and the old token for historical decryption. Importing the primary is not
permission to discard the old subkeys.

`legacy-migration.sh import-ssh-breakglass HOME LEGACY_VAULT LEGACY_PERSIST` copies the latest
timestamped legacy SSH break-glass private key into the open Cryptid vault. It derives
the public key and refuses to commit unless it matches the latest public file under
`LEGACY_PERSIST/breakglass/`. It refuses an existing destination. It does not open either
vault, touch hardware, import PGP, create the new age break-glass key, or run `apply`.
The operator must open and close both vaults and verify the resulting generations.
Both import modes require `HOME/private` to be a mounted vault, not merely an existing
directory. They refuse to write secrets to bare `/persist` after a failed LUKS open.

`reset-secondary-applets.sh 33205814` is a separate destructive step. It refuses to
run unless the secondary is the only attached YubiKey, requires the operator to type
the exact reset phrase, and resets FIDO2/U2F, PIV, then OpenPGP. It stops on failure.
It does not change OTP, OATH, USB, or NFC configuration. A partial reset requires
inspection before any retry. Run it only after the file-backed material and recovery
plan have been checked and the operator has approved destruction of the secondary's
test state.

`fido-askpass.sh` is an `SSH_ASKPASS` helper for FIDO2 PIN prompts. It refuses non-PIN
requests, opens `/dev/tty` directly so prompts never leak onto OpenSSH's stdout, disables
echo while reading the PIN, and restores terminal state and closes fd 3 on exit or
signal.

`seed-synthetic-migration.sh` and `check-synthetic-migration.sh` are the synthetic
rehearsal hooks used by `nix run .#migration-simulated`. They run only inside
`schema-simulated`'s isolated disposable home (`CRYPTID_SIMULATION_SYNTHETIC=1`): the seed
script generates disposable legacy PGP and SSH keys for `legacy-migration.sh` to import,
and the check script verifies that the imported primary fingerprint was preserved, old
subkeys were excluded, new subkeys were added under the same primary, and the imported
SSH break-glass key was not regenerated.

These are plain scripts. Copy and review them on the bootable USB; they need not be Nix
packages. [`offline-migration.md`](../docs/offline-migration.md) gives the operator
sequence, mount-path arguments, and cutover checks. Copy the self-contained ignored
`.production-schema.nix` separately into the new Cryptid home's `schema/default.nix`.
`nix run .#migration-simulated -- .production-schema.nix` rehearses imports and the
full Cryptid workflow with synthetic keys and fake hardware. It substitutes
`age-tarball` for the production LUKS vault and does not validate the real token or
USB storage. Do not treat a passing rehearsal, successful imports, or an applet reset as authorization to
retire the old token.
