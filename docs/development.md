# Development

Enter the development shell before running the project tools:

```sh
nix develop
```

Run the flake checks with:

```sh
nix flake check
```

## Hardware rehearsal

The hardware double runs Cryptid against simulated applets in an isolated namespace. It
tests Cryptid's commands, plugin dispatch, and the protocol it sends to the applets. It
does not test a real token's firmware, touch enforcement, attestation, entropy, or
interoperability. The PIV applet answers attestation requests, because that is how a
client reads a slot's PIN and touch policies back, but the statements it signs chain to
nothing and prove no provenance. It also models Iris (`0x5FC121`) PIN-gated read access
and `c2sp.org/piv-data` storage for `age` `tagpq` landings, but omits real YubiKey NVM
limits, firmware-specific custom object-ID support, and arbitrary-APDU `PIN_POLICY_ALWAYS`
freshness clearing.

Run one schema fixture, the whole applicable schema corpus, a conformance fixture, or the simulated migration:

```sh
nix run .#schema-simulated -- tests/schema/valid/protocol-v0.1.0.nix
nix run .#schema-simulated-corpus
nix run .#conformance-simulated -- tests/conformance/pgp-landing.json
nix run .#migration-simulated -- tests/migration-pq-schema.nix
```

`nix flake check` runs the schema corpus, every simulated conformance fixture (checking response shape, read-only behavior, and convergence for fixtures with `"converges": true`), `checks.migration-simulated`, and NixOS VM tests (`checks.luks` for real LUKS lifecycle/rekey/recovery and `checks.migration-vm` for a full post-quantum migration combining real LUKS with the hardware double). The schema corpus skips only fixtures named in `tests/schema/simulated-refusals.nix`. Recovery and real-token interoperability still require physical hardware checks.
