---
tags:
  - type/plan/task
  - scope/core/state
status: done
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
[ADR-0011](../../docs/adr/0011-irreversible-operations-commit-atomically.md). A plugin never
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
- [x] Create and inspect the app home layout; `schema/` as a directory, not a file --
      `cryptid.home.Home` creates `schema/` and `public/`, and leaves `private/` to the
      vault, since state.md has it exist only while the vault is open.
- [x] Class/type path placement, with a `secret` artifact outside the vault as a failure --
      `private/` being absent *is* the vault being closed, so asking for a secret box
      while it is closed is refused rather than caught later.
- [x] `@N` assignment and write-timestamp naming, newest-timestamp-is-current discovery --
      a generation is a directory named `<timestamp>@<N>`
      ([ADR-0026](../../docs/adr/0026-a-generation-is-a-directory-named-timestamp-then-number.md)),
      timestamp first so listing and sorting is the discovery.
- [x] Per-generation metadata file: creation timestamp and deployment target, nothing else
      -- plain `key: value` lines, with an unknown key refused rather than ignored.
- [x] Temp-area-then-commit, leaving zero trace on failure -- `<timestamp>@<N>.staging`
      beside the destination, so the commit is one rename and secret material never leaves
      the vault, not even in passing.
- [x] Retention with retired-but-referenced generations pinned; no automatic secret
      deletion -- `prunable` returns nothing at all for `secret`, keeps the newest N
      otherwise, and takes pinned numbers from the caller. Retirement is not recorded yet:
      state.md fixes the metadata file's fields at two, and a `retired` mark has no
      producer until rotation exists. `pinned` is the seam it will use.
- [x] Hand-built generation round-trip test -- `tests/test_generations.py::HandBuilt`
      builds one with `mkdir` and a text editor, then reads it back as cryptid's own.
