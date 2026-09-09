---
tags:
  - type/plan/task
  - scope/core
status: todo
blocked-by: []
---

`verify` and `proof` declare `targets` as `nargs="+"` (`src/cryptid/cli.py:74`), so both
demand an explicit list. There is no spelling for "everything the schema declares".

The protocol fixture has seventeen targets. The live-fire checklist asks for `proof` and
`verify` clean afterwards, which today means typing all seventeen names, or composing a
shell loop at the console, at the exact moment attention should be on the output. Both
verbs are non-mutating, so a bare `cryptid verify` has no destructive reading to guard
against -- unlike `apply`, where demanding explicit targets is the safety property.

`probe` is worse: it is in `plugins.VERBS` and reachable only through `verify.run`, so the
checklist item asking for `probe` to be honest about what it cannot see has no command at
all. Either it becomes a verb or the checklist item is wrong; both are fine, but the
current state is that a milestone acceptance criterion cannot be performed.

> [!NOTE]
> `Manifest.declared()` already walks every kind, and `schema-simulated` reimplements that
> walk in inline Python to build its own argv. If core grows a no-targets form, that
> reimplementation should go away rather than sit alongside it.

# Tasks
- [ ] `verify` with no targets verifies everything declared
- [ ] `proof` with no targets proves everything declared
- [ ] Resolve `probe`: a CLI verb, or a corrected acceptance criterion with the reason
      written down
- [ ] Retire `schema-simulated`'s inline name-walking if core now offers the same thing
