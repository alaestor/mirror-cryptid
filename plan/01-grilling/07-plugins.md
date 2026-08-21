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

Carries a decision from [[plan/01-grilling/03-protocol]]: a YubiKey-config plugin
(or similar) should be able to expose a physical token's name/serial/purpose as
inventory metadata, so hardware-tier credentials can name which token they're bound
to. Mechanism undecided.

# Tasks
- [ ] Grill to resolve the OPENs and pressure-test scenarios
- [ ] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [ ] Update `CONTEXT.md` with any resolved vocabulary
- [ ] Write `docs/plugins.md`
