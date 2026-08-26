---
tags:
  - type/plan/task
  - scope/core
status: todo
blocked-by:
  - "[[plan/05-age-and-joint-operations/05-materialization-and-the-cascade]]"
---

Found while re-running `test_plugin_age.py` during
[[plan/05-age-and-joint-operations/05-materialization-and-the-cascade]]: it already fails
against `04-the-age-plugin`'s own committed code (confirmed by stashing and running it
directly against `dbfacff`), so it predates this task and is core-scoped rather than
age-specific — `generations.stage()` is shared by every plugin that stages a generation.

`generations.stage()`'s own exception handling
(`src/cryptid/generations.py`, the `except BaseException` branch inside `stage()`) removes
the staging leaf directory it made
(`shutil.rmtree(staging.path, ignore_errors=True)`), but `staging.path.mkdir(parents=True)`
may have created one or more *parent* directories that did not exist before (e.g.
`private/age/`, `private/age/alice/`), and those are left behind, empty, after a failed
apply. No secret material leaks — the leftover directories are empty — but it breaks the
"zero trace" claim `plugin_pgp.py`'s and `plugin_age.py`'s own proof-gated `apply` tests
make (ADR-0044), and `test_plugin_age.py`'s
`Apply.test_a_proof_gated_apply_refuses_and_leaves_zero_trace` catches it directly.

`plugin_pgp.py`'s equivalent test does not appear to catch this — check why before assuming
this is age-only: either pgp's proof-gated-apply test does not assert full-tree emptiness
the way age's does, or pgp's staging path never introduces a *new* parent directory in its
own test fixture (e.g. `private/pgp/` already exists from an earlier step in the same test).
Both are worth confirming empirically rather than assumed.

# Tasks
- [ ] Reproduce directly against `generations.stage()`, isolated from either plugin, to
      confirm the mechanism described above rather than trusting this write-up
- [ ] Fix `stage()` so a failure leaves exactly what existed before it ran: either track
      which of `artifact`'s ancestor directories `mkdir(parents=True)` actually created and
      remove only those on failure, or restructure so the staging path never needs a new
      parent (e.g. pre-creating `artifact` itself in `apply`, outside the exception-cleanup
      window, the way `mint_commands`'s own `mkdir -p` step already does for the generative
      case)
- [ ] Confirm `plugin_pgp.py`'s equivalent test against the same failure mode, adding
      assertions if it turns out to be silently passing over the same gap
- [ ] `tests/test_plugin_age.py`'s `Apply.test_a_proof_gated_apply_refuses_and_leaves_zero_trace`
      goes green without being weakened
