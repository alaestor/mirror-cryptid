---
include_toc: true
---

<div align="center">

# CryptID

[![License Proprietary](https://img.shields.io/badge/LICENSE-Proprietary-red)](LICENSE)
![Hallucinated Slop](https://img.shields.io/badge/%E2%80%94_Hallucinated%20Slop_%E2%80%94-red)

**A declarative approach to managing cryptographic credentials and their lifecycles.**

Including the provisioning and maintenance of security tokens.

With zero lock-in.

</div>

> [!TIP]
> **My sales pitch:** outline your cryptographic needs in a schema. Name artifacts, their purpose, and where they live. Automate their creation, management, and verification using known programs through predictable, explainable, highly automated workflows that can be simulated. CryptID lets you express a portion of your cryptographic security policy as code, and lets you action it as transactionally and transparently as possible (within limits, because of hardware tokens). State is just your files and CryptID itself isn't even required, so you can never be stuck; it just makes everything easier.

CryptID writes public artifacts to an app home directory, which includes an encrypted vault that holds private artifacts. Filesystem state *is* CryptID state: each generation is a reflection of the schema on disk, and `verify` compares the declaration with observed state. There are no binary formats or databases—CryptID merely orchestrates industry-standard tools and can print what it does as plain copy-and-paste CLI commands.

Automated checks exercise vaults and simulated YubiKey applets in NixOS VMs and isolated namespaces. User schemas can also be run virtualized to estimate behaviour, though proprietary hardware and firmware, along with randomness, limits the accuracy of what we can simulate. While the workflows are reproducible, obviously the cryptographic artifacts are not.

> [!CAUTION]
> Do not provision or reset a token that holds credentials you cannot afford to lose; see the [hardware warning](docs/operation.md#hardware-warning).

## Start here

To interact with hardware tokens, ensure `pcscd` is running (on NixOS, set `services.pcscd.enable = true;`, plus udev rules if running FIDO2 unprivileged).

Run directly from the flake
```sh
nix run . -- --help
```
or in a shell
```sh
# shell with cryptid CLI only; default package.
# its dependencies are internal to its closure.
nix shell .
cryptid --help
```
or in a shell with tools
```sh
# shell including pinned native tools on PATH
# sq, oct, gpg, age, ykman, cryptid-fido-askpass, etc.
nix shell .#cryptid-with-tools
cryptid --help
```

Use `nix build .#cryptid-with-tools` to build a self-contained bundle for offline/air-gapped systems.

Use `nix develop` when hacking on CryptID itself.

Create an app home directory and place a Nix declaration at `schema/default.nix` (see [docs/configuration.md](docs/configuration.md) for a minimal schema; `vault.provider = "luks"` requires root for `vault init`/`open`/`close`/`rekey`, while `age-tarball` runs unprivileged).

### CLI usage

Here's an example workflow to provision a new artifact identified as `alice/primary` in `/path/to/home/schema/default.nix`

```sh
# set cryptid's app home
# or you can pass `--home /path/to/home` every time
export CRYPTID_HOME=/path/to/home

# You can separately specify a single-file schema other
# than the default $CRYPTID_HOME/schema/default.nix
# export CRYPTID_SCHEMA=/path/to/schema.nix
# or by passing `--schema /path/to/schema.nix`

# make the encrypted vault
cryptid vault init

# open the encrypted vault
cryptid vault open

# optional: print the rule and native CLI commands
cryptid explain alice/primary

# do a read-only dry run; compares schema against current state:
# will flag any risks and prerequisites, and destructive actions
cryptid plan alice/primary

# apply executes and refreshes RECOVERY.md in the app home;
# a manual, of sorts, for using bare CLI tools without cryptid
cryptid apply alice/primary

# optional: touchless, read-only audit of the whole schema;
# basically a health check while secrets are readable.
# it can also be run while the vault is closed, but it will skip
# checks that need to inspect `private/` artifacts.
# Can catch corruption, tool errors, public/private/token drift.
# Ideally run after opening and before closing the vault, but
# `apply` narrowly proofs its changes regardless.
cryptid verify

# close / encrypt the vault; generates a new vault artifact,
# so the previous N generations of the vault are recoverable.
# N = `vault.retain`, default `5`
cryptid vault close
```

`apply` mutates state — creating private keys, advancing generations, or resetting declared token applets. Read [Operating Cryptid](docs/operation.md) before running it against real hardware.

## Documentation

- [Overview](docs/overview.md)
- [Configuration](docs/configuration.md)
- [Operating Cryptid](docs/operation.md)
- [Plugins](docs/plugins.md)
- [Development](docs/development.md)
- [Glossary](CONTEXT.md)
- [Active ADRs](docs/adr/README.md)


## Project architecture

CryptID is modular. `age`, `pgp`, `ssh`, and `yubikey` are implemented as plugins, while the `age` tarball and `LUKS` container vault backends sit behind a pluggable backend interface inside core. While we don't have a stable external plugin API, the project is designed to be extensible—new tokens, new crypto, new artifacts, new workflows, and new tooling can be added cleanly. Core is stdlib Python, while plugins bring their own dependencies (for example, the PGP plugin uses [sequoia-pgp](https://gitlab.com/sequoia-pgp/sequoia)).

> [!NOTE]
> **History:** This project is an experiment, born out of a personal need, that replaces my hand-crafted [legacy suite](https://git.0x04.cc/alaestor/flake/src/commit/96ec396c7424fbf73a04e77298c82582c4983590/data/cryptid) of `expect` and `bash` script automations that were present on a bootable airgapped [nixos host](https://git.0x04.cc/alaestor/flake/src/commit/96ec396c7424fbf73a04e77298c82582c4983590/modules/host/cryptid.nix) image of the same name. One of the primary objectives is zero lock-in, facilitated by a (hopefully) simple, readable implementation, an `explain` command that spells out operations in plain CLI commands, and an automatically maintained `RECOVERY.md` for standalone recovery.
