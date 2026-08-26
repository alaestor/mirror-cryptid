---
tags:
  - type/plan/task
  - scope/core
  - scope/nix
status: todo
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
- [ ] `schema.nix`: `identities` block; validate `identity` references against it
- [ ] `credential.nix`: `identity`, nullable, default null
- [ ] `pgp.nix`: `identity` block removed; `userids` under `config`
- [ ] `plugin.nix`: `schema` narrows to assertions; it may no longer declare options
- [ ] `manifest.py`: `find()` expands an identity to its credentials, uniformly per command
- [ ] `plugin_pgp.py`: `userids()` reads `config.userids`
- [ ] Enhancement: print the expansion before the first confirmation, so `apply alice` shows
      its scope up front rather than leaving it to `plan`
