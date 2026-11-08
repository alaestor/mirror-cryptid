---
status: accepted
---

# `apply` re-derives the downstream closure

`plan` computes the downstream closure of the named targets and prints the extra names it found. `apply` does what `plan` printed, so a rotation needs no manual bookkeeping. The closure covers derived work whose inputs can be read again. Generative downstream work stays out of the plan and surfaces as a `verify` finding instead, because producing it is the operator's decision.

Derived work does not mint credentials, but its proof gates can consume entropy and require PINs or touches. Mutually-encryptable age groups are one such case. Planning budgets those interactions even for an existing group when scheduled upstream work may change a member. Cascading behind a flag was rejected because it would make stale derived outputs the default.
