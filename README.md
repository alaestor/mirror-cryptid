# Cryptid

Cryptid declares cryptographic credentials and applies their lifecycle. It keeps private artifacts in an encrypted vault, writes public artifacts to the app home, and records generations so that `verify` can compare the declaration with observed state.

Cryptid is pre-release software. Automated checks exercise LUKS vaults and simulated YubiKey applets in NixOS VMs and isolated namespaces, with only limited physical-token testing so far. Do not provision or reset a token that holds credentials you cannot afford to lose; see the [hardware warning](docs/operation.md#hardware-warning).

## Start here

Cryptid is a Nix flake. Enter the CLI development shell, then inspect the CLI:

```sh
nix develop .#cryptid
cryptid --help
```

The default `nix develop` shell contains tools, not the CLI. Use
`nix develop .#ceremony` (or `nix build .#ceremony`) for the CLI and shipped producer tools during a ceremony.

Create an app home and put a Nix declaration at `schema/default.nix`. The smallest useful declaration is in [docs/configuration.md](docs/configuration.md) (note: `vault.provider = "luks"` requires root for `vault init`, `open`, `close`, and `rekey`; `age-tarball` runs unprivileged). Then review work before making it:

```sh
cryptid --home /path/to/home vault init
cryptid --home /path/to/home vault open
cryptid --home /path/to/home plan alice/primary
cryptid --home /path/to/home apply alice/primary
cryptid --home /path/to/home vault close
```

`apply` changes state. It may create private keys, overwrite generations, or reset a declared token applet. Read [operating Cryptid](docs/operation.md) before running it. Simulated checks do not establish compatibility with any specific physical token or firmware revision.

## Documentation

- [Overview](docs/overview.md)
- [Configuration](docs/configuration.md)
- [Operating Cryptid](docs/operation.md)
- [Plugins](docs/plugins.md)
- [Development](docs/development.md)
- [Glossary](CONTEXT.md)
- [Active ADRs](docs/adr/README.md)
