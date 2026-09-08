# Development

Enter the development shell before running the project tools:

```sh
nix develop
```

Run the flake checks with:

```sh
nix flake check
```

The repository also provides simulated schema and conformance apps. Pass a fixture explicitly:

```sh
nix run .#schema-simulated -- tests/schema/valid/protocol-v0.1.0.nix
nix run .#conformance-simulated -- tests/conformance/pgp-landing.json
```

The simulator is for repeatable tests. It is not a substitute for real-hardware acceptance.
