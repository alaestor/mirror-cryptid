# Operating Cryptid

Run Cryptid from a controlled environment. An offline, disposable machine limits the time that vault plaintext and tool working files exist. Cryptid cannot protect a vault passphrase entered into a compromised machine, a malicious token or toolchain, or an operator under coercion.

## Normal workflow

1. Create the app home and declaration.
2. Initialize and open the vault with `cryptid vault init` and `cryptid vault open`.
3. Run `cryptid plan TARGET` and read the plan.
4. Run `cryptid apply TARGET` only after accepting its effects.
5. Run `cryptid verify TARGET` and close the vault.

`proof TARGET` tests a declared joint operation, such as encrypting to every member of a group. `verify` and `proof` take no target to mean every name the schema declares; `plan` and `apply` always require an explicit list. `explain TARGET` prints the declared rule, inputs, outputs, and commands. `path TARGET` prints an applied artifact's current path. `path` never copies or deploys it.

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

Publication uses an atomic directory rename. It does not promise power-loss durability
through filesystem synchronization. Keep independent recovery copies.

## Rehearse first

Before provisioning a token, rehearse the schema on the hardware double from a checkout:

```sh
nix run .#schema-simulated -- path/to/schema.nix
```

The rehearsal runs Cryptid and its plugins against simulated applets. It catches mistakes
in Cryptid's plan and apply paths before a reset touches a token. A fake we wrote proves
our tools behave, not that a real YubiKey does.

## Hardware warning

Applying device provisioning can reset a declared applet. Cryptid touches only applets explicitly declared for provisioning, but a reset destroys the applet's existing configuration and credentials. Read the plan, confirm the serial number, and keep independent recovery material before continuing.

OpenPGP `Fixed` touch policy cannot be relaxed without deleting the private key. A landing
must set `config.allowIrreversible = true` beside `touchPolicy = "Fixed"`; `apply --yes`
does not substitute for that acknowledgement.

Cryptid can provision the OpenPGP admin PIN and PIV management key. Both can be rotated
while the current value is known. Losing either value leaves destructive applet reset as
the recovery path, which deletes every credential in that applet. `cryptid plan` states
this consequence on the command that changes the value.

The [secondary-token run](../plan/14-v0-1-0-acceptance/02-live-fire-on-real-hardware.md)
proved the production-derived credential and landing operations on one YubiKey. It
used `age-tarball`, not LUKS, and did not establish exact touch-policy enforcement,
attestation, hardware entropy, or behavior on other firmware. Simulated checks do not
close those gaps. See [development](development.md) for what the double does cover.
