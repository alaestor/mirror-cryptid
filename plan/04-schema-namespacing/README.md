---
tags:
  - type/plan/segment
  - scope/nix
  - scope/core
blocked-by: []
---

Move every plugin-owned option under a credential's `config` block, and move the judgement
about those options to the plugin that owns them. The declaration language today merges the
shared base and the selected plugin's options into one flat attribute set, so reading a
credential gives no way to tell which fields core acts on; `expiry` sits beside `exposure`
looking equally universal while being neither.

This segment exists because hand-testing the walking skeleton surfaced design debt rather
than bugs. Settling it before writing more code was a deliberate choice: five ADRs came out
of the grilling, and the shape below is decided, not open.

- [ADR-0033](../../docs/adr/0033-rotation-cadence-is-a-flat-cryptid-scope-field.md) — cadence
  is flat, a bare duration, purely diagnostic; `meta` is expository only.
- [ADR-0037](../../docs/adr/0037-plugin-options-nest-under-config.md) — a credential is
  exactly one plugin's, and that plugin's options nest under `config`.
- [ADR-0038](../../docs/adr/0038-judgment-follows-scope.md) — `algorithm` and `expiry` move
  to the plugin with their checks; core's shared `facts` shrinks to `exists`. Supersedes
  ADR-0024.
- [ADR-0039](../../docs/adr/0039-identity-is-a-core-entity-and-a-selector.md) — identity is
  core's, shaped like `devices`, and expands as a selector.
- [ADR-0040](../../docs/adr/0040-credential-references-are-typed-edges-a-plugin-declares.md)
  — a plugin declares which of its options are references; core resolves them into one graph.

Done looks like: `tests/schema/valid/full.nix` speaks the new language, every entry in
`schema.md`'s validation list has a fixture under `tests/schema/refused/` that fails to
evaluate, and `nix flake check` is green. The docs were reconciled ahead of the code on
purpose, so where a doc and the tree disagree during this segment, the doc is the spec.

> [!CAUTION]
> The `tests/schema/` fixtures are inputs to `checks.schema`, not documentation. They must
> change in the same commit as the evaluator that reads them or the check breaks.

# Associated Tasks

%% LANDMARK %%
