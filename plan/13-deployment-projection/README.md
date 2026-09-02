---
tags:
  - type/plan/segment
  - scope/core
  - scope/schema
blocked-by:
  - "[[plan/12-sealing-host-material]]"
---

Cryptid answers a **path query** -- "you made X, where is X now?" -- and does not export.
The `deployments.<name>` block this segment was named for was grilled on 2026-09-02 and
**not built**: a declared layout would have to re-promise, outside the app home, every
invariant [ADR-0013](../../docs/adr/0013-app-home-schema-is-cryptids-sole-operating-source-of-truth.md)
and [ADR-0015](../../docs/adr/0015-app-home-directory-is-a-private-artifact-store-not-the-nix-store.md)
give cryptid inside it, in a place where cryptid can neither enforce nor observe them. What
the operator lacked was never the copying; it was knowing where a thing is, since
[ADR-0023](../../docs/adr/0023-artifact-paths-are-derived-not-declared.md) made the path
derived so nobody has to write it down.

So: a `path` verb resolving a target, a generation, and a plugin-published role to a
filesystem path; `secret`-class artifacts answerable while the vault is open, which is the
primary case; one stable line on stdout for `"$(cryptid path ...)"` to consume. Export,
bundling, and deployment are the operator's own script. The escape hatch `plugins.md`
deferred -- transforming material against a public key cryptid never minted -- is served the
same way and is now closed.

[ADR-0079](../../docs/adr/0079-cryptid-answers-a-path-query-and-does-not-export.md) and
[ADR-0080](../../docs/adr/0080-a-plugin-publishes-a-role-vocabulary-for-the-files-it-writes.md)
carry it.

# Associated Tasks

- `01` grilled the shape (done); `02` adds the role vocabulary to the plugin contract; `03`
  builds the `path` verb; `04` sweeps the projection out of the docs.
