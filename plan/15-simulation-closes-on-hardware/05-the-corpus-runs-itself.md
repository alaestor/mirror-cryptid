---
tags:
  - type/plan/task
  - scope/nix
status: done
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
- [x] One entry point that runs the applicable corpus and reports per fixture
- [x] Fixtures expected not to apply are named in one place with their reason, so a sweep
      distinguishes "known" from "new"
- [x] Register it as a check, and register `conformance-simulated` alongside it

# Decided: it gates

Nested `unshare -rm` works inside a build sandbox with `sandbox = true` and
`filter-syscalls = true`, verified by building a derivation that does nothing else. The
double's isolation namespace is therefore reachable from a check, and "opt-in" was a choice
nobody had made rather than a constraint -- which is presumably why
`conformance-simulated`'s own non-gating status never got argued either.

It gates because the failure this segment exists to correct is a subsystem that stopped
building, then stopped applying, while unit tests stayed green across the whole span. A
sweep nobody runs reproduces exactly that. A few minutes is cheaper than the audit that
found it.

`conformance-simulated` gates on the same reasoning; leaving it opt-in would preserve a
rationale that no longer describes anything.

If the gated sweep proves flaky under the sandbox, that is a defect in the double and is
fixed there. It is not grounds to un-gate. The first gated run should be watched rather
than assumed.

Both gates now pass in the Nix sandbox. `schema-simulated` runs every applicable schema
fixture, including `landing-age.nix` and `protocol-v0.1.0.nix` against the PIV double.
`conformance-simulated` exercises the plugin contract against the same reader.
