---
tags:
  - type/plan/task
  - scope/core/state
status: todo
spec: []
blocked-by:
  - "[[plan/02-walking-skeleton/01-flake-and-devshell]]"
---

The on-disk layout and the generation store. See
[state.md](../../docs/state.md#layout).

Cryptid owns the top two path levels and nothing below them: `class` picks `private/` or
`public/`, `type` picks the plugin subdirectory. Inside its own `<class>/<type>/` box a
plugin owns its filenames. Cryptid never templates or guesses a plugin's internal
structure — it enforces the box and the versioning layered on top of whatever name the
plugin picks.

Two identifiers travel with a generation and answer different questions: `@N` is the
stable operator-facing number, assigned once and never reused, the thing a person says
out loud. A write-timestamp in the legacy `20250714T093000` shape is the physical detail
of when the files were last written. There is **no `current` pointer file** — the newest
write-timestamp is current, discovered by listing and sorting, exactly as the legacy
scripts did.

Cryptid, not the plugin, moves an artifact into its versioned home, following the
build-in-a-temporary-area-then-commit sequence from
[ADR-0011](../../docs/adr/0011-generative-operations-commit-atomically.md). A plugin never
needs to know versioning exists.

> [!CAUTION]
> The hand-writable invariant is the acceptance test, not a slogan. Manually creating a
> correctly-named, correctly-placed file must work exactly as if cryptid had produced it.
> Write that test — build a generation by hand with `mkdir`, `cp`, and a text editor, then
> have cryptid read it back as its own. If that test is awkward to write, the layout is
> wrong.

> [!CAUTION]
> **Garbage collection is never automatic on `secret` material.** Deleting anything the
> vault holds requires an explicit, confirmed operation, no exceptions. Public and derived
> artifacts are freely regenerable and are the only things GC may prune unprompted.
> This task implements the invariant; the `prune` command is parked in
> [unplanned-feature-ideas.md](../../docs/unplanned-feature-ideas.md) and is not built here.

# Tasks
- [ ] Create and inspect the app home layout; `schema/` as a directory, not a file
- [ ] Class/type path placement, with a `secret` artifact outside the vault as a failure
- [ ] `@N` assignment and write-timestamp naming, newest-timestamp-is-current discovery
- [ ] Per-generation metadata file: creation timestamp and deployment target, nothing else
- [ ] Temp-area-then-commit, leaving zero trace on failure
- [ ] Retention with retired-but-referenced generations pinned; no automatic secret deletion
- [ ] Hand-built generation round-trip test
