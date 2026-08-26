---
tags:
  - type/plan/task
  - scope/core
  - scope/schema
status: done
blocked-by: []
---

Make a group a thing core can call a verb on. No age code here, and no `proof`: this is the
dispatch gap underneath both, and it is currently a `KeyError`.

`manifest.resolve()` reads `attributes["type"]` for every kind in `KINDS`, and the `groups`
submodule declares no such option. Nothing has ever resolved a group, which is why no code
materializes one. [ADR-0042](../../docs/adr/0042-any-declared-artifact-is-a-verb-target.md)
settles the fix: the evaluator derives `materializedBy` from the one `type` the members
share, and core dispatches on it.

`outputs` stays unresolvable and should fail with a message saying so rather than with a
`KeyError`. Mechanism plugins do not exist; inventing a mechanism-to-plugin mapping here
would be inventing against nothing.

> [!CAUTION]
> `recovery.write()` walks `manifest.declared()`, which now includes groups. That means
> `RECOVERY.md` will call `recover` on a group the moment this lands, against a `pgp`
> plugin that has never been asked. Handle it in this task or the runbook breaks.

# Tasks
- [x] Derive `materializedBy` on each group in `modules/lib/_schema/schema.nix`, read-only
      to the operator, and restate the mixed-type assertion's message as being about the
      materializer being unambiguous
- [x] Teach `Target`/`Manifest.resolve` to read `materializedBy` for groups and `type` for
      credentials, and to refuse an `outputs` target with a message that names why
- [x] `plugin_pgp` answers every verb for a group target: `describe`, `plan`, `probe`,
      `recover`, and a materializing `apply` for `signers.asc`
- [x] `verify` on a group: the plugin's `probe` compares the file against the members and
      returns a `Finding` on drift. Core never parses the file
- [x] Close the `probe` gap in `plugin_pgp.probe()`: a `Finding` when the vault is open and
      `key.pgp` is absent
      ([artifact-model.md](../../docs/artifact-model.md#known-gaps-and-a-future-rework-of-verify))
- [x] Tests: a group resolves and dispatches; an `outputs` target refuses legibly;
      `RECOVERY.md` describes a group; drift is a finding; a missing secret key is a finding
