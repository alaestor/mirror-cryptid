---
tags:
  - type/plan/task
  - scope/yubikey
status: done
blocked-by: []
---

# Run the protocol on the secondary token

The scope, prior inventory, and rehearsal are in
[the secondary run design](03-secondary-run-design.md). The live run below used the
secondary token with the operator's explicit approval for FIDO2, PIV, and OpenPGP resets.

Use serial `33205814` and an isolated, disposable app home. The production schema names
the primary token, serial `27413718`, and must not be run unchanged against live hardware.
Inventory the secondary token before designing any reset or slot replacement. Past sessions
may have left useful state on it.

> [!CAUTION]
> An applet reset destroys its credentials, and a landing can replace the key in a slot.
> Record the exact targets and effects, then obtain approval before running a destructive
> step. Disconnect the primary token during the run.

# Tasks

- [x] Record the code revision, current secondary-token applet and slot state, and which
      operations the prior sessions actually exercised. Do not count an unrecorded run as
      acceptance evidence.
- [x] Derive a test schema that names only the secondary serial. The serial-only variant
      passed the full simulated ceremony in a disposable home and vault.
- [x] Review the complete live `plan`, including every prompt, touch, reset, slot import,
      and key generation. Record expected behavior and obtain approval for exact destructive
      steps before `apply`.
- [x] Run `apply` and record a sanitized transcript of each operation and its observed PIN
      and touch behavior. Keep PINs, passphrases, management keys, and private material out of
      the record.
- [x] Run bare `proof` and `verify`, inspect the generated `RECOVERY.md`, and confirm public
      artifacts against the token. Record every failure or limitation rather than treating
      exit status alone as acceptance.
- [x] Record the result with the schema, code revision, token serial, expected and observed
      behavior, and unresolved findings. If it passes, update the README hardware warning,
      operating guide, and this checklist to state the tested scope. Do not claim general
      production readiness from one passing token run.

## Live result, 7 October 2026

The run used revision `6855765e2b268fb9d2af1ed3ae70bd7b21694713` and serial
`33205814`. The isolated home was `/tmp/cryptid-live-33205814-20261007`; its schema
hashed to `94570cdb860cea2a31b1168986e328c122545c628bdb6d4ca67d1b175d26e73a`.
It differed from the production-derived secondary schema only by using `age-tarball`
instead of LUKS. Evaluation found one device and five landings, all on `33205814`.
The full plan named 18 targets. Only the secondary token was attached before each
destructive command. The primary was reattached only after testing ended and the
disposable vault closed.

The operator approved erasing the secondary's existing FIDO2/U2F credentials, PIV
slots 9C and 82, and OpenPGP keys. The first FIDO reset missed its five-second insertion
window and changed nothing. The second reset succeeded after reinsertion and touch;
the PIN was unset and credential storage returned from 99 to 100. A disposable FIDO
PIN was set. Cryptid then minted the offline PGP primary, both subkeys, the vault SSH
CA, and both break-glass keys. It reset and provisioned PIV and OpenPGP once each,
generated the age identity in PIV slot 82, and imported the CA into PIV slot 9C.
The new OpenPGP subkeys were copied to their intended slots. No whole-token or
post-run reset occurred.

The first `apply` stopped before any target ran because `diceware` was absent from the
initial PATH. Retrying with the pinned `diceware` package and development shell reached
FIDO SSH generation, where `ssh-keygen` could not launch `ssh_askpass`. The token still
had eight FIDO PIN attempts and 100 free credential slots. A test-only askpass helper
using the disposable PIN let a narrower retry create and prove the resident SSH key.
That retry stopped when `oct` briefly failed to find the OpenPGP card; `oct list` and
`status` then found it, and a second narrow retry finished the two subkey copies and
the age and SSH groups. Retrying the original 18 targets would have rotated applet
secrets, so it was not done. The helper and apply launcher were removed afterward.

The FIDO reset required a touch. The age group and bare `proof` asked for the PIV PIN;
Cryptid also prompted for new OpenPGP user and PIV PINs. FIDO SSH generation and proof
completed after the operator was asked to touch. Subprocess buffering prevents an
exact touch count or a claim that each configured touch policy was enforced. No PIN
retry counter fell: PIV and OpenPGP each reported three attempts, FIDO eight.

Whole-schema `verify` exited successfully. It could not inspect the PIV CA or FIDO SSH
credential without PIN/touch and warned about both. Whole-schema bare `proof` then
passed every applicable operation, including PIV CA signing, OpenPGP encryption and
signing, age decryption, FIDO SSH signing, and both group proofs. Token readback showed
PIV slot 82's new certificate, OpenPGP signing fingerprint
`99febb3fb4274b371626e73f2fc4f89bd896aeba`, encryption fingerprint
`175f5ed9bbe63162c4fac33af84bdb2533e47411`, and one FIDO credential for
`ssh:Alaestor`. `verify` matched the age identity and OpenPGP keys to their records;
the functional proofs checked the PIV CA and FIDO key against their public artifacts.

The generated `RECOVERY.md` exposed a documentation bug: it described the signing
subkey as an authentication key and called vault-backed subkeys certify-only and the
card copy their sole copy. The plugin's recovery text and focused tests were corrected
after the vault was closed. The disposable guide is a snapshot of the old text; no
further live-token calls were made to regenerate it. LUKS, touch enforcement, other
firmware, and the production token remain untested. The secondary still holds the test
keys and disposable PINs; its cleanup needs separate authorization.
