# Cryptid

Cryptid declares cryptographic credentials and applies their lifecycle. It keeps private artifacts in an encrypted vault, writes public artifacts to the app home, and records generations so that `verify` can compare the declaration with observed state.

This is pre-release software. The real-hardware acceptance run is still outstanding. Do not use it to provision or reset a token that holds credentials you need.

## Start here

Cryptid is a Nix flake. Enter the development shell, then inspect the CLI:

```sh
nix develop
cryptid --help
```

Create an app home and put a Nix declaration at `schema/default.nix`. The smallest useful declaration is in [docs/configuration.md](docs/configuration.md). Then review work before making it:

```sh
cryptid --home /path/to/home vault init
cryptid --home /path/to/home vault open
cryptid --home /path/to/home plan alice/primary
cryptid --home /path/to/home apply alice/primary
cryptid --home /path/to/home vault close
```

`apply` changes state. It may create private keys, overwrite generations, or reset a declared token applet. Read [operating Cryptid](docs/operation.md) before running it. The simulated hardware checks do not prove behavior on a physical YubiKey.

## Documentation

- [Overview](docs/overview.md)
- [Configuration](docs/configuration.md)
- [Operating Cryptid](docs/operation.md)
- [Plugins](docs/plugins.md)
- [Development](docs/development.md)
- [Glossary](CONTEXT.md)
- [Active ADRs](docs/adr/README.md)

The previous documentation is preserved in [docs/.old](docs/.old). It is historical reference, not current guidance.
