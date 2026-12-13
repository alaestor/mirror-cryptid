# Operating Cryptid

Run Cryptid from a controlled environment. An offline, disposable machine limits the time that vault plaintext and tool working files exist. Cryptid cannot protect a vault passphrase entered into a compromised machine, a malicious token or toolchain, or an operator under coercion.

## Normal workflow

Enter the pinned operator environment with `nix develop .#ceremony`. It includes
Cryptid and the producers used by the shipped protocol, including `diceware`,
`openssl`, and `shuf`. The simulator uses the same producer dependency list.
Custom declarations must supply their own additional producer executables.
Apply checks producer availability before asking for destructive consent. It runs
producers only when preparing replacement PINs.

1. Create the app home and declaration.
2. Initialize and open the vault with `cryptid vault init` and `cryptid vault open`.
3. Run `cryptid plan TARGET` and read the plan.
4. Run `cryptid apply TARGET` only after accepting its effects.
5. Run `cryptid verify TARGET` and close the vault.

Apply never unlocks the vault. Open it explicitly before applying vault-dependent
changes, even when using `--yes`. Public-only changes can run with the vault closed.

`plan` and `apply` include downstream derived artifacts, including `age-encrypt`
outputs. Resealing waits for its inputs and proves the new ciphertext before storing
it. It does not export or deploy the result. OpenPGP certification and revocation
still require explicitly naming their outputs.

`proof TARGET` tests a declared joint operation, such as encrypting to every member of a group. `verify` and `proof` take no target to mean every name the schema declares; `plan` and `apply` always require an explicit list. `explain TARGET` prints the declared rule, inputs, outputs, and commands. `path TARGET` prints an applied artifact's current path. `path` never copies or deploys it.

## Native recipes and proof results

For shipped plugins, `explain TARGET` describes a native recipe independently of
whether apply has work to do. It does not run PIN producers or inspect a token.
Replace marked input generations, card identifiers, and device paths only after
checking their identities. Authentication instructions distinguish current values
from replacements and identify the private input channels.

Recipe destinations are fresh directories; never substitute an existing generation.
The commands reproduce payloads, not publication metadata or operation records.
They do not automatically perform every proof gate used by apply. Follow each
inspection gate before proceeding to a destructive command; these recipes are not
unattended scripts. For `age` `tagpq` landings, `age-plugin-yubikey --generate --type tagpq`
accepts only a factory-default or PIN-protected PIV management key and refuses
Cryptid-provisioned custom unprotected management keys. Do not run
`ykman piv access change-management-key --protect` on a Cryptid-managed token; doing so
invalidates the vault's stored management key. Use `cryptid apply` for Cryptid-provisioned
tokens.

Proof prints each target's result as it completes, including non-applicable checks.
If interrupted, it summarizes completed results, the uncertain target, and work not
attempted. A successful functional challenge does not resolve a PIN-gated observation
warning or establish a token's complete policy. FIDO enrollment and its separate
signing proof announce their phases and may each require the FIDO PIN and touch.

## Generation order and retention

Within each artifact's history, the number in `<timestamp>@<number>` defines publication
order. The highest number is current, even after a clock correction. Retention removes
the lowest numbers first. Timestamps remain readable records of the clock at publication,
not authority for choosing the newest material.

Hand-built and imported histories must use unique, increasing numbers within each
artifact. A history with duplicate numbers is refused. Preserve a copy and resolve its
intended order before renumbering; do not use timestamps alone to guess that order.
Numbers in separate artifacts are independent.

Private and public halves carry the same `operation` identity in their metadata.
Each directory rename is atomic, but publishing the two halves is not one atomic
operation. If interrupted between them, apply can derive the missing public half
from the preserved private material without minting another key. Legacy pairs without
operation identities are matched by timestamp only when that second is unambiguous
in both histories.

Cryptid syncs each generation's contents and publication directory before reporting
success. If sync fails after the rename, inspect the visible generation before
retrying. Unpublished staging directories left by an interruption do not block a
retry. Keep independent recovery copies.

## Interrupted applet provisioning

Before changing an applet, Cryptid saves `.pending/current.env`,
`.pending/candidate.env`, and `.pending/operation.json` in that applet's private
artifact directory. These are ordinary private files. Saved candidates are not
confirmed current values. Each reset or role change is recorded as `saved`,
`attempted`, then `confirmed` only after its command succeeds.

If an operation stops, preserve all three files and the previous generations.
`attempted` means the device outcome is uncertain, even when a command reported an
error. Do not retry apply, reset as rollback, or try both PINs. Probe reports pending
state, and consumers refuse to authenticate with stored values until it is resolved.

Use the record to identify the physical serial, applet, and exact unfinished step.
For a role never attempted, the previous value remains in force. For a confirmed
role, the candidate is in force. A confirmed reset establishes only that applet's
factory state. Establish an attempted step's outcome independently before any
further authentication; if that is impossible, stop and plan recovery rather than
spend retry attempts guessing. Complete only the remaining native operations and
mark their steps confirmed after successful execution. Never mark a saved value
confirmed merely because its file exists.

When every step is confirmed, a narrow apply of the device-secret target finishes
local publication without touching the hardware. This also resumes a failed local
publication after successful hardware changes. It does not rotate the applet again.

## Rehearse first

Before provisioning a token, rehearse the schema on the hardware double from a checkout:

```sh
nix run .#schema-simulated -- path/to/schema.nix
```

The rehearsal runs Cryptid and its plugins against simulated applets. It catches mistakes
in Cryptid's plan and apply paths before a reset touches a token. A fake we wrote proves
our tools behave, not that a real YubiKey does.

Conformance checks response shape and read-only behavior in a synthetic app home.
Fixtures with `"converges": true` also require a plan with no actions after apply.
Recovery and cryptographic capability need separate workflow and native-consumer
checks. A physical-token acceptance run needs explicit authorization.

## Hardware warning

Applying device provisioning can reset a declared applet. Cryptid touches only applets explicitly declared for provisioning, but a reset destroys the applet's existing configuration and credentials. Read the plan, confirm the serial number, and keep independent recovery material before continuing.

OpenPGP `Fixed` touch policy cannot be relaxed without deleting the private key. A landing
must set `config.allowIrreversible = true` beside `touchPolicy = "Fixed"`; `apply --yes`
does not substitute for that acknowledgement.

Cryptid can provision the OpenPGP admin PIN and PIV management key. Both can be rotated
while the current value is known. Losing either value leaves destructive applet reset as
the recovery path, which deletes every credential in that applet. `cryptid plan` states
this consequence on the command that changes the value.

A rehearsal on one disposable YubiKey exercised production-derived credential and
landing operations with an `age-tarball` vault (using classic `tag` age landings).
`age` `tagpq` landings (custom PIV objects `0x5FA100 | slot`, Iris `0x5FC121` PIN gating,
and RFC 9925 unsigned certificates) have been exercised only on the hardware double, not
on a physical YubiKey. Under `tagpq` with `pinPolicy = "never"`, the ML-KEM-768 seed is
stored unencrypted in publicly readable PIV data; choose `"once"` or `"always"` if you
want the post-quantum seed PIN-sealed. A separate VM test exercises real
LUKS, including rekey and manual recovery. Neither establishes exact touch-policy
enforcement, attestation, hardware entropy, or behavior on other firmware. See
[development](development.md) for what the double covers.
