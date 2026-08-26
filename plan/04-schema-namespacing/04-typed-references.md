---
tags:
  - type/plan/task
  - scope/nix
status: todo
blocked-by: "[[plan/04-schema-namespacing/01-config-block-and-shared-base]]"
---

Per [ADR-0040](../../docs/adr/0040-credential-references-are-typed-edges-a-plugin-declares.md):
`plugin.nix` grows `references`, a list of attribute paths into the plugin's `config` naming
which options point at another declared artifact. Core resolves them against the same
`declared` predicate `outputs.inputs` uses, and folds them into the one dependency graph, so
cycle refusal reaches credentials for the first time.

Cardinality is read from the value's shape — null contributes no edge, a string one, a list
or attribute set many. Nothing is declared about it.

`eval.nix` is where the edges are computed, because that is where `composed` lives; they
reach `schema.nix`'s existing `producers`/`reachable`/`cyclic` as a `specialArg`, the same
way `credentials` does today.

> [!NOTE]
> `config.certifiedBy` is decided but **not built here**. It lands with subkeys. This task
> delivers the mechanism and at least one refused fixture exercising it.

# Tasks
- [ ] `plugin.nix`: `references` option, list of attribute paths
- [ ] `eval.nix`: assert each path resolves to a declared option; collect edges by value shape
- [ ] `schema.nix`: credential edges join the graph; dangling and cyclic both refuse
- [ ] `tests/schema/refused/`: a dangling plugin reference, and a credential cycle
- [ ] `docs/schema.md`'s validation list gains no new entry it does not have a fixture for
