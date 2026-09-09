---
tags:
  - type/plan/task
  - scope/nix
status: todo
blocked-by:
  - "[[plan/15-simulation-closes-on-hardware/01-every-valid-fixture-is-applicable]]"
---

`schema-simulated` takes one fixture at a time and is invoked by hand. Nothing notices
when a fixture stops applying -- which is exactly how it came to be that no fixture
applied at all, for as long as it did.

Whether this gates is a judgement call and not this task's to make alone: the run needs
the double's mount namespace and takes tens of seconds per fixture. `conformance-simulated`
is the precedent, and it is opt-in and non-gating.

> [!NOTE]
> The `PASS`/`FAIL` sweep in task 01 was a shell loop over `tests/schema/valid/*.nix`.
> Whatever this becomes should not be more elaborate than that loop plus a pass list.

# Tasks
- [ ] A single entry point that runs the applicable corpus and reports per-fixture
- [ ] Decide, with the operator, whether it gates `nix flake check` or stays opt-in
- [ ] Quieten `vault adopt`'s `RECOVERY.md` warning, which every run prints before the
      card has anything to report and which reads like a failure
