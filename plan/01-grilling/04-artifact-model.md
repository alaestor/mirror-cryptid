---
tags:
  - type/plan/task
  - scope/design
status: todo
spec: []
blocked-by:
  - "[[plan/01-grilling/03-protocol]]"
---

`docs/brainstorming/artifact-model.md` — 1 **OPEN**. The conceptual core: artifacts,
derived vs generative, generations, groups, rules. `principles.md` singles out the
artifact graph as a legibility risk ("if it can't be printed on one screen, it's too
clever") — worth stress-testing directly.

Carries two decisions from [[plan/01-grilling/03-protocol]]: (1) design the
algorithm-compatibility check (paired resident/break-glass credentials must use
compatible algorithms) as a group-policy evaluation, per `docs/protocol.md`
"Algorithm choice is policy, compatibility is protocol"; (2) N-identity support is a
schema-shape consequence, not a special case — make sure the artifact model doesn't
assume exactly one identity anywhere.

# Tasks
- [ ] Grill to resolve the OPEN and pressure-test scenarios
- [ ] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [ ] Update `CONTEXT.md` with any resolved vocabulary
- [ ] Write `docs/artifact-model.md`
