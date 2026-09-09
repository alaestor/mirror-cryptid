---
tags:
  - type/plan/task
  - scope/schema
  - scope/core
status: done
---

Build the `settings` block ADR-0036 introduced on paper and nothing has implemented:
`settings.warnings-as-errors`, the `--werror` / `--no-werror` overrides, and
[ADR-0073](../../docs/adr/0073-diagnostics-are-named-and-levelled-individually-by-the-operator.md)'s
per-diagnostic levels.

Neither half exists in the tree today -- `severity` and `settings` appear in `docs/` and
four ADRs and in no `.nix` or `.py` file. Every finding core grows before this lands
hardcodes a judgment that has to be unpicked later; the first of them
([[plan/00-archive/09-hardware-credentials/10-pgp-hardware-exposure-and-vault-subkeys]]'s
`sole-certifier`) is already queued behind it.

# Tasks
- [x] `settings.warnings-as-errors` in the schema module, and `--werror`/`--no-werror`
      overriding it per invocation in either direction
- [x] `settings.diagnostics.<name>` : enum `off | debug | info | warn | error`
- [x] The name set is core's own and closed; an unknown name is refused at **evaluation**,
      with the known names listed in the message
- [x] Every finding `verify.py` emits carries its name, and its level is looked up rather
      than assumed
- [x] A promoted finding changes an exit status and nothing else (ADR-0036) -- no prompt, no
      workflow, no mutation
- [x] Fixtures: an unknown diagnostic name refused; a levelled finding accepted

Landed: `Finding.name`, the closed `NAMES` registry in `src/cryptid/verify.py` (mirrored
by hand as `diagnosticNames` in `modules/lib/_schema/schema.nix`), `settings.diagnostics.
<name>` and `settings.warnings-as-errors` in the schema, `verify.leveled`/`verify.failed`
implementing the override and promotion, and `--werror`/`--no-werror` in `cli.py`. Every
existing `Finding`/finding-dict site across core and every plugin now carries a name.
`plugin_pgp/verbs.py`'s deferred `sole-certifier` finding
([[plan/00-archive/09-hardware-credentials/10-pgp-hardware-exposure-and-vault-subkeys]]) is next.
