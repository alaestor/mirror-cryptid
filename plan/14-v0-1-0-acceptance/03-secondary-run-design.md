---
tags:
  - type/plan/task
  - scope/yubikey
status: done
---

# Scope the secondary-token run

Use the production declaration's *operations*, not its device mapping. The live schema is
`.secondary-acceptance-schema.nix`, an ignored, standalone copy of the production schema
with one declared device, `yubikey-test` at serial `33205814`. Its SHA-256 is
`e2ba829207ae2c6d5b23a6620ab20b87fef32fbe687cec298706fe76758b1468`;
the source `.production-schema.nix` is
`e64d37f1a35a75f2a7320fec1664828272de5467f0f83cce8a2221c5e02d79a7`.
Recheck both hashes, diff the two files, and reject any evaluated device or landing
that names serial `27413718` before the live run. Do not copy the production vault or
app home. Use a new disposable home and vault, separate from both existing homes.

## Read-only inventory, 6 October 2026

`ykman list --serials` reported only `33205814`; `ykman --device 33205814 info`
reported firmware 5.7.4 and enabled OpenPGP, PIV, and FIDO2. Read-only applet queries
found these existing objects:

| Applet | Observed state | What the run would destroy or replace |
| --- | --- | --- |
| OpenPGP | Signing fingerprint ends `498A 2259`, touch On; decryption fingerprint ends `FFAB E453`, touch Cached. PIN and admin PIN have 3 attempts left; reset code has 0. | Cryptid's OpenPGP provisioning resets the entire applet, including both keys and its PINs. |
| PIV | Key in slot 9C; key and certificate in slot 82. PIN and PUK each have 3 attempts left. | Cryptid's PIV provisioning resets the entire applet, including both slots, PIN, PUK, and management key. |
| FIDO2 | PIN has 8 attempts left; credential storage remaining is 99. The credential's identity was not read because listing requires a PIN. | A separate FIDO reset would erase all FIDO2 and U2F credentials and the FIDO PIN. Cryptid does not provision or reset FIDO2. |

These may be artifacts of earlier experiments, but that has not been established. No
reset, authentication attempt, or slot write was made for this inventory. OTP, OATH,
and YubiHSM Auth were not inventoried and are outside the proposed run.

## Test boundary

Run the entire production-derived schema, including the offline PGP certification
primary and its signing and encryption subkeys, the vault-minted SSH CA imported into
PIV slot 9C, the card-generated age identity in PIV slot 82, the discoverable FIDO2 SSH
credential, both offline recovery keys, and the age and SSH public groups. This is more
useful than a narrow PIV or OpenPGP smoke test because it tests the cross-plugin order,
private-material provenance, and recovery claims of the intended protocol. It does not
test the larger `protocol-v0.1.0.nix` fixture's host-signing output; that output is not
in the production declaration.

Cryptid should reset and provision OpenPGP and PIV once each, then mint/copy their
keys. The OpenPGP subkeys are vault-minted and copied, not generated on-card. PIV slot
82 is generated on-card; slot 9C receives the vault-backed CA. FIDO2 minting does not
replace an existing credential, but for a clean baseline the proposed run separately
resets FIDO2 immediately before `apply`. This requires unplug/replug and a touch. A
post-run reset of these three applets is a separate destructive action, not implicit
cleanup. No whole-token reset is proposed.

The production policies imply prompted OpenPGP user PIN and PIV PIN, generated
OpenPGP admin PIN, PIV PUK and management key, and FIDO2 PIN entry. Expect token touch
for OpenPGP signing, age use under the cached touch policy, and FIDO2 SSH generation
and signing. The CA's PIV policy is PIN once and touch off. Record each actual prompt
and touch; do not infer enforcement from the schema or an exit code.

## Gates before live `apply`

1. Resolve the simulation gap below and rehearse the full schema. The double has serial
   `12345678`, so `.secondary-acceptance-simulated.nix` differs from the live schema
   only at that serial. Never use the simulated file for live operation.
2. Confirm only serial `33205814` is attached. Re-inventory it, including the FIDO
   credential list if the operator can supply its PIN without exhausting retries.
   Confirm the existing objects may be lost; there is no promise to restore them.
3. Create a new app home and vault, copy in the reviewed live schema, evaluate the
   manifest, and check every device and landing serial. Open the vault and run a full
   `plan --print-commands` for every declared target. Compare the commands and effects
   with this design. Stop on any unreviewed action or target.
4. Obtain the operator's approval for the exact FIDO reset, Cryptid's OpenPGP and PIV
   resets, slot 9C import, slot 82 generation, FIDO2 credential creation, and any
   post-run resets. Arrange an attentive period for PIN entry, unplug/replug, and touch.

During `apply`, keep a sanitized transcript, including the command revision, schema
hash, token serial, action order, PIN/touch observations, and failures. Never log PINs,
passphrases, management keys, or private material. Afterward run bare `proof` and
`verify`, inspect `RECOVERY.md`, compare the public artifacts with token readback, and
test the age and SSH group proofs. Close the disposable vault. Record any deviation;
one successful run does not prove production readiness or legacy migration.

## Rehearsal finding

At revision `568b07e9935174745402f0c62afd914970e090ec`, the simulated variant
planned all targets and applied through PIV slot 82 generation. It stopped at the SSH
CA's `copy-to-piv` import with `SW=0x6d00 (INVALID_INSTRUCTION)`. The PIV double did
not yet model key import. This was a simulation coverage gap, not evidence about the
real token. The gap is closed at revision `9ec1743eac31bea673e2ee20cfd0023eaefa4ea4`:
the double now imports the CA, and the SSH plugin writes its restoration instructions
into `RECOVERY.md`.

The full simulated ceremony then passed with the serial-only variant. It applied all
targets, proved the PIV CA by a signature, passed bare `proof` and `verify`, and checked
the recovery document. `verify` still warns that it cannot confirm the PIV CA and FIDO2
SSH credential without a PIN or touch; the separate `proof` succeeded for both. This
does not replace a fresh live `plan`, a real touch observation, or destructive approval.
