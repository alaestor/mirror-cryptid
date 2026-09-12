---
status: accepted
---

# `apply` re-derives the downstream closure

`plan` computes the downstream closure of the named targets and prints the extra names it found, and `apply` does what `plan` printed, so a rotation needs no manual bookkeeping. The closure covers only outputs whose inputs can all be read again, so a cascaded step never mints, consumes entropy, spends a touch, or prompts, and anything generative downstream stays out of the plan and surfaces as a `verify` finding instead, because producing it is the operator's decision. Cascading behind a flag was rejected, since no operator wants a stale output badly enough to ask for it.
