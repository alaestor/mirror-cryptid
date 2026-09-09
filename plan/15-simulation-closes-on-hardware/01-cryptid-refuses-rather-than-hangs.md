---
tags:
  - type/plan/task
  - scope/core
status: todo
blocked-by: []
---

`session.Session.prompt` defaults to `getpass.getpass` and nothing in `src/cryptid` ever
calls `isatty`. Given a stdin that is not a terminal but stays open, cryptid prints a bare
prompt and waits forever.

Found by accident: a `cryptid proof` over the protocol's targets, run from a script, sat
for eight minutes behind `pin for yubikey-primary.piv.pin:` with no indication that it was
waiting on a person who was never going to arrive. The operation itself takes seconds.

This is not only a scripting concern. `plan` and `verify` are the two verbs an operator is
most likely to wire into something automatic, and a hang there is worse than a refusal --
it looks like the hardware is stuck, which invites exactly the kind of improvised
intervention a provisioning ceremony must not have.

> [!NOTE]
> The refusal has to name what it wanted. "Cannot prompt" is not actionable; "cannot prompt
> for `pin: yubikey-primary.piv.pin` (stdin is not a terminal)" tells the operator both what
> to supply and where to supply it.

# Tasks
- [ ] Detect a non-interactive stdin before the first prompt, not at it
- [ ] Refuse with the requirement's own name, the way `Refused` already reads elsewhere
- [ ] Decide whether a non-interactive run should be able to supply PINs another way, or
      whether refusing is the whole answer -- an operator question, not an implementation one
- [ ] A test that asserts the refusal, since a regression here reappears as a hang and a
      hanging test is indistinguishable from a slow one
