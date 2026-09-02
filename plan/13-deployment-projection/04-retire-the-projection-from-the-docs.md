---
tags:
  - type/plan/task
  - scope/docs
status: todo
blocked-by:
  - "[[plan/13-deployment-projection/01-grilling-the-projection]]"
---

The projection was documented as a future feature in several places before it was decided
against. `CONTEXT.md`, `docs/state.md`, and `docs/plugins.md` were reconciled when the ADRs
landed; this task is the sweep for whatever else still promises a declared layout, a
cryptid-performed copy, or an operator-supplied mechanism escape hatch.

Per the standing rule that a finalized doc is reconciled in place rather than annotated with
a correction, and [ADR-0004](../../docs/adr/0004-generated-documentation-never-hand-maintained.md)
for anything generated.

# Tasks
- [ ] Grep `docs/` and the plan tree for `export`, `deploy`, `projection`, and `extension.`
      and reconcile each hit against ADR-0079
- [ ] `docs/artifact-model.md`: confirm it never implies an output can land outside the app
      home
- [ ] `docs/unplanned-feature-ideas.md`: drop or rewrite anything the query now serves
- [ ] Rename the segment directory once the tree is otherwise clean --
      `13-deployment-projection` names the thing that was not built
