---
tags:
  - type/plan/task
  - scope/nix
status: todo
blocked-by: []
---

Implement the shape [[plan/03-plugin-distribution/01-grilling-plugins-as-packages]]
settled, recorded in
[ADR-0041](../../docs/adr/0041-a-plugin-is-a-package-carrying-both-halves.md). This is
the code-and-fixtures follow-through; no design decisions remain open, including the
IFD question surfaced while planning this task (see the note below and ADR-0041's body)
— it changed the plan, not the destination.

## What changes

- `cryptid.plugins : attrsOf path` (`modules/core/schema.nix`) is **kept**, unchanged in
  shape, as the pure-eval devtool registry `checks.schema`'s fixture corpus and
  `flake.lib.evalSchema` read. `modules/plugins/pgp.nix` keeps registering
  `cryptid.plugins.pgp = ./_schema/pgp.nix;` exactly as today.
- New: `cryptid.official-plugins` / `cryptid.thirdparty-plugins`, both `listOf package`,
  defaulting to `[ cryptid-plugin-pgp ]` and `[ ]`. This is the composed set
  `modules/core/package.nix`'s generated evaluator reads, keyed by each package's `pname`
  with the `cryptid-plugin-` prefix stripped, asserting no two composed packages share a
  name.
- A `mkCryptidPlugin` builder (new, likely `modules/lib/` or alongside
  `modules/plugins/`): given a name and a schema module, produces a package whose output
  has `share/cryptid/<name>/plugin.nix`. Exact placement and signature are implementation
  judgment calls; the contract it must satisfy is ADR-0041's — a package built with it
  cannot have a missing or duplicate schema module.
- `modules/core/package.nix`'s `evaluator`: reference
  `${pkg}/share/cryptid/${name}/plugin.nix` per composed package instead of the current
  plain `path` value. Confirm (don't just assume) this stays string interpolation only —
  no `import`, no `readDir` — or the IFD-avoidance ADR-0041 relies on regresses silently.
  Expose `evaluator` itself via `config` (e.g. `config.cryptid.schemaEvaluator`) so
  `checks.nix` can reach the same derivation `manifest.py` gets wired to at runtime — see
  the `checks.unit` item below.
- `pgp` splits out of the main `cryptid` derivation into its own package, built with
  `mkCryptidPlugin`, `pname = "cryptid-plugin-pgp"`. Decide during implementation whether
  it shares `cryptid`'s Python source tree via `lib.fileset` (likely) or needs its own —
  ADR-0020 binds language and tree, not derivation, so sharing the tree is expected, not
  optional-but-nice. `modules/plugins/pgp.nix` grows the package definition alongside its
  existing `cryptid.plugins.pgp` registration (both point at the same `_schema/pgp.nix`).

## `checks.unit` moves off the eval-time shortcut (new, not in the original grilling)

`checks.unit`'s `CRYPTID_TEST_MANIFEST` is currently produced by calling
`schemaManifestJSON` (hence `evalSchema`) directly as a bare Nix function, at flake-eval
time. That only ever worked because a plugin's schema module was a plain source file; once
`official-plugins`' composed set is what the real enum comes from, this must instead shell
out to the generated evaluator from *inside* `checks.unit`'s own builder, exactly the way
`manifest.py` calls it at genuine runtime:

```
nix-instantiate --eval --strict --json --argstr file <schema> <evaluator>
```

so the plugin package becomes an ordinary build dependency of the check derivation
(realized when the check builds, like any other input) rather than something evaluation
itself has to force. `checks.schema` is **not** touched by this — it deliberately stays
on the `cryptid.plugins` pure-eval registry; see ADR-0041 for why rewriting its
fixture-corpus harness to do the same isn't worth it.

## Fixtures and tests (standing gotcha, see `.claude/handoff.md`'s recurring-gotchas list
if still present, or re-derive from `checks.unit`/`checks.schema`)

- `tests/schema/valid/full.nix` and `skeleton.nix` exercise the real evaluated manifest —
  any option-name or plugin-composition-shape change needs reflecting there.
- `tests/test_plugin_pgp.py`'s `FALLBACK`, and `tests/test_manifest.py` /
  `tests/test_dispatch.py`'s own standalone `FALLBACK`/`MANIFEST` fixtures, need
  hand-updating to match however the composed plugin set now surfaces to Python (if at
  all differently — confirm the runtime JSON manifest shape is actually unaffected, since
  this is a build-time packaging change, not a schema-shape change).

# Tasks
- [ ] Write `mkCryptidPlugin` and confirm it makes a malformed plugin output
      unrepresentable, per ADR-0041
- [ ] Add `official-plugins`/`thirdparty-plugins` to `modules/core/schema.nix`, including
      the name-collision assertion; leave `cryptid.plugins` in place, untouched
- [ ] Update `modules/core/package.nix`'s evaluator generation to read from the composed
      package set; confirm no IFD is introduced; expose the evaluator via `config`
- [ ] Split `pgp` into its own package built with `mkCryptidPlugin`, keeping its
      `cryptid.plugins.pgp` devtool registration alongside it
- [ ] Move `checks.unit`'s manifest generation to `nix-instantiate` against the exposed
      evaluator, run inside its own builder
- [ ] Update `tests/schema/valid/{full,skeleton}.nix` and the standalone Python test
      fixtures
- [ ] `nix fmt` and `nix flake check` green
