---
tags:
  - type/plan/task
  - scope/core
status: todo
---

Make `outputs` a real verb target. They are declared in the schema today
(`docs/schema.md`'s sketch: `mechanism`, `inputs`, `class`, output-feeding-output) and
`manifest.resolve()` refuses to hand one back, so no mechanism plugin is dispatchable and
the `mechanism` kind has never carried weight.

Core owns this, and builds it before the plugin that needs it exists --
[[plan/12-host-material-rekeying]] is the first, and one plugin needing an entity first does
not make core's entity that plugin's property. `02` built `landings` on exactly this
reasoning.

# Tasks
- [ ] `manifest.resolve()` hands back an `outputs` target; `TYPE_FIELD` already maps it
- [ ] Dispatch `describe`/`plan`/`apply`/`probe`/`export`/`recover`/`proof` to the plugin
      named by `mechanism`
- [ ] `inputs` resolve to declared artifacts -- credentials, groups, or other outputs -- and
      an unresolvable input is refused at evaluation
- [ ] Path derivation and generations for an output, on the terms ADR-0034 and ADR-0026
      already set
- [ ] `verify` and garbage collection see outputs; `endangered` does not (an output holds no
      device material)
- [ ] Conformance fixtures cover an `outputs`-kind target, the way `08` is doing for
      `landings`
