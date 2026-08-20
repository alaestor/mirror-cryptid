---
tags:
  - type/plan/task
  - scope/design
status: done
spec: []
blocked-by: []
---

`docs/brainstorming/principles.md` had zero **OPEN** markers, but grilling still
surfaced real ambiguity: the scope of "no lock-in" against credential material's
intrinsic opacity, the unit the legibility test applies to, and how much control
flow a rule may contain. Resolved into `docs/principles.md` plus four ADRs.

# Tasks
- [x] Grill for hidden assumptions and edge cases
- [x] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
    ([[docs/adr/0001-no-lock-in-scoped-to-cryptids-own-state]],
    [[docs/adr/0002-legibility-over-cleverness]],
    [[docs/adr/0003-rules-forbid-policy-branching]],
    [[docs/adr/0004-generated-documentation-never-hand-maintained]])
- [x] Update `CONTEXT.md` with any resolved vocabulary — n/a, no domain terms
    introduced here (meta-principles, not domain vocabulary)
- [x] Write `docs/principles.md`
