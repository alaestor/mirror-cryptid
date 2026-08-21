---
tags:
  - type/plan/task
  - scope/design
status: todo
spec: []
blocked-by:
  - "[[plan/01-grilling/06-state]]"
---

`docs/brainstorming/plugins.md` — 2 **OPEN**. Plugin kinds, contract, interaction
requirements.

Carries a decision from [[plan/01-grilling/02-threat-model]]: vault `init`/`open`/
`close` should be modeled as a plugin contract, the same as any other credential-type
plugin, rather than hardcoded to one backend. See
[[plan/01-grilling/06-state]] for the backend interface this plugs into.

# Tasks
- [ ] Grill to resolve the OPENs and pressure-test scenarios
- [ ] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [ ] Update `CONTEXT.md` with any resolved vocabulary
- [ ] Write `docs/plugins.md`
