---
tags:
  - type/plan/task
  - scope/core
status: done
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
- [x] Detect a non-interactive stdin before the first prompt, not at it
- [x] Refuse with the requirement's own name, the way `Refused` already reads elsewhere
- [x] Point the refusal at the producer, not just at the terminal (see the decision below)
- [x] A test that asserts the refusal, since a regression here reappears as a hang and a
      hanging test is indistinguishable from a slow one

# Decided: refusing is the whole answer

A non-interactive run gets no second channel for PINs, because it already has the first
one. `Session.resolve` serves a `pin:` from the device secret's `secrets.env` artifact
(`roles.py`), `new-pin` is resolved ahead of `pin` so an applet provisioned in the same
batch adopts the value it was just given, and `$CRYPTID_VAULT_PASSPHRASE` (ADR-0028) opens
the vault that holds it. A protocol whose applets cryptid provisions is already scriptable
end to end; the eight-minute hang was cryptid falling back to a prompt for something it
could have been told to manage.

An env-var or fd channel per role would be a second, worse vault -- PINs spread across an
environment for the length of a ceremony, with no generations and no provenance.

The prompt therefore survives for exactly one case: an applet cryptid does not provision,
which has no producer to declare. Bringing such a device under management is a matter of
writing a `secrets.env` generation for it, which is bookkeeping rather than a new
mechanism, and is out of scope here.

The refusal must name the remedy and not only the diagnosis -- the operator's next move is
to declare a producer for that applet or to run interactively, and a message that stops at
"stdin is not a terminal" converts a hang into a dead end.

The rehearsal supplies passcodes through producers and so exercises the managed path only.
That gap is accepted: the prompt is an input point, not a branch in the logic -- once a
value is held, the flow and the operations downstream are identical whichever way it
arrived. What goes untested is a `getpass` call, not a path through cryptid.
