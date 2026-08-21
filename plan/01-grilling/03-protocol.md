---
tags:
  - type/plan/task
  - scope/design
status: todo
spec: []
blocked-by:
  - "[[plan/01-grilling/02-threat-model]]"
---

`docs/brainstorming/protocol.md` — 5 **OPEN**. Owns credential policy: what keys
exist, where they live, rotation cadence. Not to be confused with "cryptid protocol"
(an operator's own deployment policy, out of scope — see `CONTEXT.md`); watch for that
conflation while grilling this doc's name and content.

Carries the deferred **OPEN: token loss without revocation** from
[[plan/01-grilling/02-threat-model]] (`docs/threat-model.md`, Accepted risks) — resolve
it here.

# Tasks
- [ ] Grill to resolve the OPENs and pressure-test scenarios
- [ ] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [ ] Update `CONTEXT.md` with any resolved vocabulary
- [ ] Write `docs/protocol.md`
