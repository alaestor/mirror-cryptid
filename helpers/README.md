# Offline migration helpers

These scripts are for the planned promotion of YubiKey `33205814`, not general Cryptid
commands. They must be reviewed and carried to the air-gapped machine by the operator.
Do not run them against the current primary token, `27413718`.

`legacy-migration.sh import-pgp-primary HOME /vault /persist` imports the latest
legacy PGP secret export after checking its primary fingerprint against the latest
public certificate. It strips all old subkeys from the new primary artifact so
Cryptid can mint and identify new subkeys without ambiguity. The old export, its
subkeys, and its revocation certificate remain in the legacy files. Preserve those
files and the old token for historical decryption. Importing the primary is not
permission to discard the old subkeys.

`legacy-migration.sh import-ssh-breakglass HOME /vault /persist` copies the latest
timestamped legacy SSH break-glass private key into the open Cryptid vault. It derives
the public key and refuses to commit unless it matches the latest public file under
`/persist/breakglass/`. It refuses an existing destination. It does not open either
vault, touch hardware, import PGP, create the new age break-glass key, or run `apply`.
The operator must open and close both vaults and verify the resulting generations.

`reset-secondary-applets.sh 33205814` is a separate destructive step. It refuses to
run unless the secondary is the only attached YubiKey, requires the operator to type
the exact reset phrase, and resets FIDO2/U2F, PIV, then OpenPGP. It stops on failure.
It does not change OTP, OATH, USB, or NFC configuration. A partial reset requires
inspection before any retry. Run it only after the file-backed material and recovery
plan have been checked and the operator has approved destruction of the secondary's
test state.

This is not yet a complete migration. New key generation, the functional age
break-glass key, and cutover checks remain on [`todo.md`](../todo.md). Do not treat
successful imports or an applet reset as authorization to retire the old token.
