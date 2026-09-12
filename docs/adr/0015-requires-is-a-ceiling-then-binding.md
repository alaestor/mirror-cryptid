---
status: accepted
---

# `requires` is a ceiling in `describe` and binding in `plan`

A plugin's per-verb `requires` in `describe` is a ceiling, the most that verb could need over any target, and core reads it for capability prechecks and conformance tier selection before a target is resolved. `plan`'s `requires` is computed against resolved targets and binds: it is what core budgets and prompts for, and what `apply` may assume was spent. A plugin reached without its binding requirements met raises rather than answering `not-applicable`, because that answer means there is nothing to prove about the target, not that core should ask again with the vault open.
