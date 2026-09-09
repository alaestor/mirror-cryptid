# Operating Cryptid

Run Cryptid from a controlled environment. An offline, disposable machine limits the time that vault plaintext and tool working files exist. Cryptid cannot protect a vault passphrase entered into a compromised machine, a malicious token or toolchain, or an operator under coercion.

## Normal workflow

1. Create the app home and declaration.
2. Initialize and open the vault with `cryptid vault init` and `cryptid vault open`.
3. Run `cryptid plan TARGET` and read the plan.
4. Run `cryptid apply TARGET` only after accepting its effects.
5. Run `cryptid verify TARGET` and close the vault.

`proof TARGET` tests a declared joint operation, such as encrypting to every member of a group. `verify` and `proof` take no target to mean every name the schema declares; `plan` and `apply` always require an explicit list. `explain TARGET` prints the declared rule, inputs, outputs, and commands. `path TARGET` prints an applied artifact's current path. `path` never copies or deploys it.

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

Use `nix run .#conformance-simulated` and `nix run .#schema-simulated` for development checks. They do not prove touch enforcement, firmware behavior, attestation, hardware entropy, or real-device interoperability.
