---
tags:
  - type/plan/task
  - scope/core
status: todo
blocked-by:
  - "[[plan/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks]]"
---

[ADR-0049](../../docs/adr/0049-requires-is-a-ceiling-in-describe-and-binding-in-plan.md):
`describe`'s per-verb `requires:` becomes a ceiling, `plan`'s becomes binding, and a plugin
called without its declared requirements raises.

Independent of the recipe work and landable alongside it. The behavioural fix is small and
the surface is wide: every plugin's `describe` grows a ceiling, core's precheck learns which
answer to read for which question, and `plugin_ssh.proof` stops answering `not-applicable`
for a closed vault. `plugin_age` already raises and is the reference.

# Tasks
- [ ] `describe` answers a per-verb requirement ceiling in all three plugins
- [ ] `plan`'s `requires:` is what core budgets and prompts from
- [ ] Core prechecks capability against the ceiling before resolving targets
- [ ] `plugin_ssh.proof` raises on a closed vault rather than answering `not-applicable`
- [ ] Tests: a ceiling that under-declares its own `plan` is a `PluginError`
