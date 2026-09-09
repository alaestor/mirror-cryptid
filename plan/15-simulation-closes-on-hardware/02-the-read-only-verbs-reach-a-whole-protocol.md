---
tags:
  - type/plan/task
  - scope/core
status: done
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
- [x] `verify` with no targets verifies everything declared
- [x] `proof` with no targets proves everything declared
- [x] Resolve `probe`: a CLI verb, or a corrected acceptance criterion with the reason
      written down
- [x] Retire `schema-simulated`'s inline name-walking if core now offers the same thing

# Decided: `probe` stays a plugin verb

`probe` answers facts; `verify` is what judges them. A `cryptid probe` would print those
facts unjudged, which is a second and weaker `verify` for the operator to interpret --
including the `probe-requires-interaction` case, where the honest answer is already a
finding rather than a fact.

So the acceptance criterion was wrong, not the surface. "`probe` honest about what it
cannot see" is observed through `verify`'s findings, and the live-fire checklist now says
so (`plan/14-v0-1-0-acceptance/02-live-fire-on-real-hardware`).

# Retired: `schema-simulated`'s inline walk

The inline Python was a topological sort plus an exposure filter. `cascade.scheduled`
already orders whatever batch `apply` is handed, and a hardware-exposure credential whose
landing mints it needs no filtering out -- both were confirmed by running the protocol
fixture end to end against the double with the names in `Manifest.declared()`'s plain
order. The walk is now six `jq` lookups, and `schema-simulated` no longer needs a Python.
