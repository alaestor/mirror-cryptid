---
tags:
  - type/plan/task
  - scope/design
status: todo
spec: []
blocked-by:
  - "[[plan/01-grilling/04-artifact-model]]"
---

`docs/brainstorming/schema.md` — 6 **OPEN**, the most of any doc. The declaration
language and its UX. `principles.md` already overrides one call here: implicit
break-glass creation from `recovery = "breakglass"` is wrong; declare both, link
explicitly.

Carries three decisions from [[plan/01-grilling/03-protocol]]: rotation cadence is a
mandatory per-credential field with **no default**; a hardware-tier credential can
name the physical token it's bound to (e.g. serial) as inventory metadata; algorithm
choice (SSH key type, age post-quantum or not) is a per-credential/per-plugin
parameter, no protocol default.

# Tasks
- [ ] Grill to resolve the OPENs and pressure-test scenarios
- [ ] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [ ] Update `CONTEXT.md` with any resolved vocabulary
- [ ] Write `docs/schema.md`
