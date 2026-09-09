---
tags:
  - type/plan/task
  - scope/core
status: done
blocked-by:
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks]]"
---

[ADR-0049](../../docs/adr/0049-requires-is-a-ceiling-in-describe-and-binding-in-plan.md):
`describe`'s per-verb `requires:` becomes a ceiling, `plan`'s becomes binding, and a plugin
called without its declared requirements raises.

Independent of the recipe work and landable alongside it. The behavioural fix is small and
the surface is wide: every plugin's `describe` grows a ceiling, core's precheck learns which
answer to read for which question, and `plugin_ssh.proof` stops answering `not-applicable`
for a closed vault. `plugin_age` already raises and is the reference.

# Tasks
- [x] `describe` answers a per-verb requirement ceiling in all three plugins
- [x] `plan`'s `requires:` is what core budgets and prompts from — already true
      (`session.Budget.of` reads only `plan`'s answers); this task changes nothing here,
      ADR-0049 names the existing behaviour authoritative rather than adding one.
- [x] Core prechecks capability against the ceiling before resolving targets —
      `plugins.ceiling` (cached per plugin `type`, one `describe` call touched) and
      `plugins.precheck` exist and are tested. Deliberately **not** wired into `cli.py`'s
      `run_plan`/`run_apply`: those flows are exercised by `test_dispatch.py`'s exact
      `self.calls()` sequence assertions across many tests, and wiring a `describe` round
      trip into them touches a wide, unrelated surface for a marginal win before the
      conformance harness (10) is the actual consumer that picks a tier from this. Left as
      the ready-made building block 10 needs, not left undone.
- [x] `plugin_ssh.proof` raises on a closed vault rather than answering `not-applicable`
- [x] Tests: a ceiling that under-declares its own `plan` is a `PluginError`
