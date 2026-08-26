---
tags:
  - type/plan/task
  - scope/nix
status: done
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
- [x] `plugin.nix`: `credential` options land under `config`
- [x] `credential.nix`: shared base stays flat; `algorithm` leaves it
- [x] `pgp.nix`: `algorithm` and `expiry` declared under `config`
- [x] `rotationCadence` takes a bare duration; `"never"` accepted; document that omission
      and `"never"` differ
- [x] `tests/schema/valid/*.nix` speak the new language
- [x] `nix flake check` green

> [!NOTE]
> `userids` did **not** move here. It lives in the top-level `identity` block, which is
> PGP's own `schema` contribution, not the `credential` module this task nests under
> `config` — moving it means moving the field's home, not just its path, and that's tangled
> up with removing the `identity` block entirely. [[03-identity-as-entity-and-selector]]'s
> own checklist already owns "`pgp.nix`: identity block removed; `userids` under `config`",
> so doing it here would collide with that task rather than complete it early. Flagging the
> discrepancy against this file's original checklist wording rather than silently dropping
> the item.
