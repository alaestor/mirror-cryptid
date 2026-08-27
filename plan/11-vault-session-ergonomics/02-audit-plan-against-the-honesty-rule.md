---
tags:
  - type/plan/task
  - scope/core
status: todo
blocked-by: []
---

`plan` may overstate the work it would do and must never understate it, and it may never
overstate destruction. The rule is written
([docs/plugins.md](../../docs/plugins.md#what-plan-may-say-and-in-which-direction-it-may-be-wrong),
[ADR-0062](../../docs/adr/0062-a-plugin-reports-destructiveness-rather-than-core-inferring-it.md))
and `plugin_yubikey` was built against it. The other three predate it and were checked by
eye, which is how the misreading this rule came from survived four plugins in the first
place.

The related correction is already in: a `describe` ceiling is a *bound*, not a precondition
(ADR-0049), so `plan` being called with the vault shut is core calling it correctly rather
than a contract violation. That reading is what makes the audit's question "does it
overstate in the safe direction" rather than "should it have been called at all".

# Tasks
- [ ] Walk `pgp`, `age`, and `ssh`'s `plan` for every target kind, with the vault shut and
      open, and confirm each errs upward on work and never announces destruction it cannot
      confirm
- [ ] Same walk for `probe` and `proof`, which have the same shut-vault exposure and no
      rule stated for them yet — decide whether the rule generalises or stops at `plan`
- [ ] Add the shut-vault case to whatever the conformance harness ends up asserting
      ([[plan/06-ssh-and-the-plugin-contract]]), since it is a fixture state rather than a
      hardware one and costs nothing to cover
