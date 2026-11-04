# Cryptid

Cryptid declares cryptographic credentials and applies their lifecycle. It keeps private artifacts in an encrypted vault, writes public artifacts to the app home, and records generations so that `verify` can compare the declaration with observed state.

This is pre-release software. One production-derived run completed on a disposable
secondary YubiKey, but it needed manual retries and a test-only PIN helper. It used
`age-tarball` rather than production LUKS. Do not use Cryptid to provision or reset a
token that holds credentials you need. See the
[live-run record](plan/14-v0-1-0-acceptance/02-live-fire-on-real-hardware.md) before
relying on its hardware behavior.

## Start here

Cryptid is a Nix flake. Enter the CLI development shell, then inspect the CLI:

```sh
nix develop .#cryptid
cryptid --help
```

The default `nix develop` shell contains tools, not the CLI. Use
`nix develop .#ceremony` for the CLI and shipped producer tools during a ceremony.

Create an app home and put a Nix declaration at `schema/default.nix`. The smallest useful declaration is in [docs/configuration.md](docs/configuration.md). Then review work before making it:

```sh
cryptid --home /path/to/home vault init
cryptid --home /path/to/home vault open
cryptid --home /path/to/home plan alice/primary
cryptid --home /path/to/home apply alice/primary
cryptid --home /path/to/home vault close
```

`apply` changes state. It may create private keys, overwrite generations, or reset a declared token applet. Read [operating Cryptid](docs/operation.md) before running it. Neither the simulated checks nor one secondary-token run establish general hardware compatibility.

## Documentation

- [Overview](docs/overview.md)
- [Configuration](docs/configuration.md)
- [Operating Cryptid](docs/operation.md)
- [Plugins](docs/plugins.md)
- [Development](docs/development.md)
- [Glossary](CONTEXT.md)
- [Active ADRs](docs/adr/README.md)
