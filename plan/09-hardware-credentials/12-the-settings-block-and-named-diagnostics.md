---
tags:
  - type/plan/task
  - scope/schema
  - scope/core
status: todo
---

Build the `settings` block ADR-0036 introduced on paper and nothing has implemented:
`settings.warnings-as-errors`, the `--werror` / `--no-werror` overrides, and
[ADR-0073](../../docs/adr/0073-diagnostics-are-named-and-levelled-individually-by-the-operator.md)'s
per-diagnostic levels.

Neither half exists in the tree today -- `severity` and `settings` appear in `docs/` and
four ADRs and in no `.nix` or `.py` file. Every finding core grows before this lands
hardcodes a judgment that has to be unpicked later; the first of them
([[plan/09-hardware-credentials/10-pgp-hardware-exposure-and-vault-subkeys]]'s
`sole-certifier`) is already queued behind it.

# Tasks
- [ ] `settings.warnings-as-errors` in the schema module, and `--werror`/`--no-werror`
      overriding it per invocation in either direction
- [ ] `settings.diagnostics.<name>` : enum `off | debug | info | warn | error`
- [ ] The name set is core's own and closed; an unknown name is refused at **evaluation**,
      with the known names listed in the message
- [ ] Every finding `verify.py` emits carries its name, and its level is looked up rather
      than assumed
- [ ] A promoted finding changes an exit status and nothing else (ADR-0036) -- no prompt, no
      workflow, no mutation
- [ ] Fixtures: an unknown diagnostic name refused; a levelled finding accepted
