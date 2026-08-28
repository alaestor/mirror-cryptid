---
tags:
  - type/plan/segment
  - scope/core
blocked-by:
  - "[[plan/09-hardware-credentials]]"
---

The `rekey` mechanism plugin: re-encrypting private material for delivery to a specific
host, agenix-style.

[ADR-0071](../../docs/adr/0071-host-material-rekeying-is-a-first-party-mechanism-plugin.md)
closed a question `schema.md`, `plugins.md`, and `state.md` had each deferred -- it is a
first-party mechanism plugin, not an external tool, because the one step that moves a private
key out of the vault should not be the only step cryptid cannot plan, prove, or version.

This is the first plugin of the `mechanism` kind, so it is also the first real exercise of
[[plan/09-hardware-credentials/11-outputs-become-dispatchable]]. That task is core's and
lands first; this segment starts from a working `outputs`.

The operator protocol driving it: a PGP signing subkey, `host-resident`, minted offline and
delivered to a builder host under age encryption to a declared recipient set --
`tests/schema/milestone/protocol-v0.1.0.nix`'s `outputs."builder-sign-for-builder"`.

# Associated Tasks
