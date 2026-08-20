---
tags:
  - type/plan/task
  - scope/design
status: todo
spec: []
blocked-by:
  - "[[plan/01-grilling/01-principles]]"
---

`docs/brainstorming/threat-model.md` — 1 **OPEN**. Owns assets, adversaries, accepted
risks, the recovery invariant, and classification vocabulary.

# Tasks
- [ ] Grill to resolve the OPEN and pressure-test scenarios
- [ ] Record the `RECOVERY.md` staleness-from-hand-edits RISK deferred from
    [[plan/01-grilling/01-principles]] (see `docs/principles.md`,
    "Mechanism: the runbook is a derived artifact")
- [ ] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [ ] Update `CONTEXT.md` with any resolved vocabulary
- [ ] Write `docs/threat-model.md`

> [!NOTE]
> Carries a deferred RISK from [[plan/01-grilling/01-principles]]: `RECOVERY.md`
> can go stale between cryptid runs from hand edits outside cryptid. Record it
> under this doc's RISK vocabulary once grilled.
