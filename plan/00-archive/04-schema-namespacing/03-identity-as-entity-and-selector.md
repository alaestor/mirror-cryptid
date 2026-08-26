---
tags:
  - type/plan/task
  - scope/core
  - scope/nix
status: done
blocked-by: "[[plan/04-schema-namespacing/01-config-block-and-shared-base]]"
---

Per [ADR-0039](../../docs/adr/0039-identity-is-a-core-entity-and-a-selector.md): the pgp
plugin's top-level `identity` block goes away. `userids` move to the primary credential's
`config`; a core `identities` block appears beside `devices`, and `identity` becomes a flat
nullable reference on the credential.

The selector half is a fan-out in `manifest.py`'s `find()`, which resolves a name across
kinds today and resolves an identity to *many* targets after this. Nothing below the
expansion changes. An identity is never a target: no artifacts, no directory, no dispatch.

> [!NOTE]
> `plugin_pgp.py`'s `userids()` reverse lookup — scan every identity for one claiming this
> credential, refuse on zero or several — deletes entirely. Both refusals become
> unrepresentable.

# Tasks
- [x] `schema.nix`: `identities` block; validate `identity` references against it
- [x] `credential.nix`: `identity`, nullable, default null
- [x] `pgp.nix`: `identity` block removed; `userids` under `config`
- [x] `plugin.nix`: `schema` narrows to assertions; it may no longer declare options
- [x] `manifest.py`: `find()` expands an identity to its credentials, uniformly per command
- [x] `plugin_pgp.py`: `userids()` reads `config.userids`
- [x] Enhancement: print the expansion before the first confirmation, so `apply alice` shows
      its scope up front rather than leaving it to `plan`

`nix flake check` is green (`checks.schema`, `checks.unit`, `checks.format`,
`checks.selftest`, `checks.toolchain`, `checks.nucleus` all pass). `credential.nix` gained a
plain `identities` list parameter beside `devices`, threaded the same way through
`eval.nix`; the assertion mirrors the existing device one. `manifest.py`'s fan-out landed as
`Manifest.expand(name)` (an identity resolves to every credential naming it, refused if
that is none) folded into `resolve_all`, which now checks for duplicate names on the
*expanded* list rather than the operator's literal words — `resolve()` itself is untouched,
so a single-target command (`explain`) still refuses an identity outright rather than
picking one of many. `cli.run_apply` calls a new `print_scope()` right after reading the
manifest, before `plan` is even asked.

`plugin_pgp.py`'s `userids()` reverse lookup is gone entirely; `check_scope` now folds
`config.userids` in with `algorithm`/`expiry` like every other plugin-owned field, and
gained one refusal of its own — `userids == []` — since that failure mode used to be the
identity block's ("declares no user IDs") and had nowhere else to land. The plugin's
`schema` module lost its only `options.*` block (`identity`) and now contributes nothing
but `config.assertions`; `plugin.nix`'s `schema` option changed only in its description, not
its type — nothing in the module system enforces "assertions only" structurally yet, so a
future plugin author who adds an option there would not be stopped by Nix, only by review
and this task's precedent.

Fixture note for the next session: `tests/schema/refused/identity-primary-cannot-certify.nix`
is deleted rather than adapted — the "primary must be certification-purpose" assertion it
tested was the identity block's own hard-relation check, and with `primary` gone as a
concept there is nothing left to name in that refusal. Replaced by
`undeclared-identity.nix`, covering the reference-validation refusal `schema.nix` gained
instead. `tests/schema/valid/{skeleton,full}.nix` and `test_plugin_pgp.py`'s `FALLBACK` all
moved `userids` under `config` and added `identity`/`identities`.
