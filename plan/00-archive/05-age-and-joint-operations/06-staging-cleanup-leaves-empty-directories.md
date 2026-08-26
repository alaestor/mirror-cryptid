---
tags:
  - type/plan/task
  - scope/core
status: done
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

`plugin_pgp.py`'s equivalent test does not exist because there is nothing for it to catch:
`pgp`'s `proof` answers `not-applicable` for its lone certify-only primary
([ADR-0030](../../docs/adr/0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md)),
so its lone credential's `apply` is never proof-gated and never takes the failure path this
bug lives on. Confirmed by reading `plugin_pgp.py`'s `apply` — it has no round-trip gate to
fail. Nothing to fix or add there.

**Fixed** in `generations.stage()`: the ancestors `mkdir(parents=True)` is about to create
are recorded, deepest first, before it runs; on failure, after the staging leaf is removed,
those same ancestors are `rmdir()`-ed in the same order, stopping the moment one is not
empty (shared with something else, e.g. a sibling credential's own box). This unwinds
exactly what this one call created and nothing it did not.

This tightened `test_generations.py`'s own
`AtomicCommit.test_a_failed_generation_leaves_zero_trace`, which previously only asserted
the artifact directory was left *empty*, not gone — too weak a contract for a directory this
same call created fresh. It now asserts the directory is gone entirely, and two new tests
pin the edges: a failure on a *second* generation leaves the first one's box standing, and a
failure never removes an ancestor a sibling credential is also using.

# Tasks
- [x] Reproduce directly against `generations.stage()`, isolated from either plugin, to
      confirm the mechanism described above rather than trusting this write-up
- [x] Fix `stage()` so a failure leaves exactly what existed before it ran: track which of
      `artifact`'s ancestor directories `mkdir(parents=True)` actually created and remove
      only those on failure
- [x] Confirm `plugin_pgp.py`'s equivalent test against the same failure mode — not
      applicable, `pgp`'s `apply` has no proof gate to fail
- [x] `tests/test_plugin_age.py`'s `Apply.test_a_proof_gated_apply_refuses_and_leaves_zero_trace`
      goes green without being weakened
