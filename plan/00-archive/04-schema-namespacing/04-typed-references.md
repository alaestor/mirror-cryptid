---
tags:
  - type/plan/task
  - scope/nix
status: done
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
- [x] `plugin.nix`: `references` option, list of attribute paths
- [x] `eval.nix`: assert each path resolves to a declared option; collect edges by value shape
- [x] `schema.nix`: credential edges join the graph; dangling and cyclic both refuse
- [x] `tests/schema/refused/`: a dangling plugin reference, and a credential cycle
- [x] `docs/schema.md`'s validation list gains no new entry it does not have a fixture for

`nix flake check` green. `plugin.nix` gained `references`, `listOf (listOf str)` — each
entry an attribute path resolved with `lib.attrByPath` against the credential's own
`config`, where a plugin's options actually live. `eval.nix` computes `credentialEdges`
(name → resolved names, cardinality read from the value's shape per ADR-0040) once,
alongside `composed`, and threads it into `schema.nix` as a `specialArg` beside
`credentials`/`vaultProviders`. `schema.nix`'s `producers` generalized from "an output's
declared inputs" to `edgesOf`, which also answers for a credential with edges, so
`reachable`/`cyclic` walk through credentials and outputs indifferently — no change to
either function's own body. A new `referenceAssertions` block mirrors `outputAssertions`'
shape (dangling via `declared`, cycle via `cyclic name`) rather than merging into it, since
the two iterate different attrsets (`config.outputs` vs `credentialEdges`).

No real plugin declares a reference yet — `certifiedBy` is still out of scope (per the
note above) — so the fixture corpus needed its own minimal plugin. Added `linking` to
`tests/schema/default.nix`'s `testPlugins`: one nullable `config.next` option, declared as
its only reference, enough to exercise both a dangling reference
(`refused/dangling-plugin-reference.nix`) and a two-credential cycle
(`refused/credential-reference-cycle.nix`) without waiting on subkeys. `docs/schema.md`'s
existing cycle bullet was generic over "the dependency graph" already; reworded in place to
say a credential reference reaches it too, rather than adding a new bullet with no fixture
of its own.
