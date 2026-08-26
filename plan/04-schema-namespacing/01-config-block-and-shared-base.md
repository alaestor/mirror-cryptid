---
tags:
  - type/plan/task
  - scope/nix
status: todo
blocked-by: []
---

The declaration-language change, in Nix only. Nothing in `src/cryptid/` moves here beyond
what it takes to keep reading a manifest whose credentials grew a `config` block.

Per [ADR-0037](../../docs/adr/0037-plugin-options-nest-under-config.md): `type` stays flat
and mandatory; the plugin's contributed options nest under a fixed `config` key rather than
the plugin's name, so two plugin blocks on one credential stay unrepresentable. `config` was
verified safe against the module system in all three shapes it appears in.

> [!NOTE]
> `eval.nix` layers only the *selected* plugin's credential module, so no cross-plugin merge
> exists to break. The layering point moves from the credential's root to its `config`.

# Tasks
- [ ] `plugin.nix`: `credential` options land under `config`
- [ ] `credential.nix`: shared base stays flat; `algorithm` leaves it
- [ ] `pgp.nix`: `algorithm`, `expiry`, and `userids` declared under `config`
- [ ] `rotationCadence` takes a bare duration; `"never"` accepted; document that omission
      and `"never"` differ
- [ ] `tests/schema/valid/*.nix` speak the new language
- [ ] `nix flake check` green
