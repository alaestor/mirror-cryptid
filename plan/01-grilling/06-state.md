---
tags:
  - type/plan/task
  - scope/design
status: todo
spec: []
blocked-by:
  - "[[plan/01-grilling/05-schema]]"
---

`docs/brainstorming/state.md` — 2 **OPEN**. On-disk layout, the vault, record
keeping. `principles.md` already overrides one call here: a journal must never
become authoritative, since a journal is a format that requires interpretation.

Carries a decision from [[plan/01-grilling/02-threat-model]]: vault backend (LUKS
container vs. age-encrypted tarball, etc.) is pluggable, not fixed. Design the vault
backend interface here; wire it into the plugin contract in
[[plan/01-grilling/07-plugins]].

Carries a decision from [[plan/01-grilling/04-artifact-model]]: rotation is
non-destructive by design — cryptid never destroys its own bookkeeping about a
generation when it has a choice (retired generations are retained, not deleted). The
physical retention/pruning mechanism is undecided; the legacy datetime-prefix scheme
(which doubled as rollback/pruning) is a candidate, as is something closer to
content-addressed/versioned storage — pick based on what this task actually needs, not
by carrying the legacy mechanism forward by default.

# Tasks
- [ ] Grill to resolve the OPENs and pressure-test scenarios
- [ ] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [ ] Update `CONTEXT.md` with any resolved vocabulary
- [ ] Write `docs/state.md`
