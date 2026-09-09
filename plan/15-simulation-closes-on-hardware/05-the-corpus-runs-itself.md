---
tags:
  - type/plan/task
  - scope/nix
status: todo
blocked-by:
  - "[[plan/15-simulation-closes-on-hardware/03-the-rehearsal-covers-the-whole-ceremony]]"
  - "[[plan/15-simulation-closes-on-hardware/04-every-valid-fixture-is-applicable]]"
---

`schema-simulated` takes one fixture at a time and is invoked by hand. Nothing notices when
a fixture stops applying -- which is precisely how the tool came to be in a state where it
did not build, and then, once it built, could not complete a single apply for any fixture,
for as long as it did. Unit tests were green throughout.

At 46 seconds for the largest fixture and around 11 for a small one, a full sweep is a few
minutes. That is affordable enough that "too slow to gate" should be argued rather than
assumed.

> [!NOTE]
> The sweep that produced task 04's pass list was a shell loop over
> `tests/schema/valid/*.nix` checking for a leading `cryptid:` in the output. Whatever this
> becomes need not be more elaborate than that loop plus a list of the fixtures expected to
> fail and why.

# Tasks
- [ ] One entry point that runs the applicable corpus and reports per fixture
- [ ] Fixtures expected not to apply are named in one place with their reason, so a sweep
      distinguishes "known" from "new"
- [ ] Decide, with the operator, whether it gates `nix flake check` or stays opt-in like
      `conformance-simulated`
