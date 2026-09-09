---
tags:
  - type/plan/task
  - scope/agents
status: todo
blocked-by:
  - "[[plan/15-simulation-closes-on-hardware/03-the-rehearsal-covers-the-whole-ceremony]]"
---

Nothing in `docs/` mentions the hardware double. Not `development.md`, not `operation.md`,
not an ADR by name. The rehearsal tool for the most dangerous operation cryptid performs is
undocumented, and segment 10 -- the documentation reconciliation audit -- is archived as
done.

That is a drift the audit was supposed to catch, which makes it worth more than a line in a
README: the audit's own method missed a whole subsystem, and it is worth a moment asking
why before repeating it.

Two audiences, and they want different things. A contributor needs to know the double
exists, what it does and does not prove, and how to run it. An operator planning their own
provisioning needs to know they can rehearse at all -- which is the difference between
cryptid being a thing you try on a spare token and a thing you try on your only one.

> [!NOTE]
> Segment 07's README already contains the honest limitation, in better words than a new
> attempt is likely to find: "a fake we wrote proves our tools behave, not that a real
> YubiKey does." Whatever gets written should carry that, not soften it.

# Tasks
- [ ] `docs/development.md`: the double, its tiers, and how to run a fixture through it
- [ ] `docs/operation.md`: that a rehearsal is possible, and what it cannot tell you
- [ ] Note why the segment 10 audit missed this, somewhere the next audit will read
