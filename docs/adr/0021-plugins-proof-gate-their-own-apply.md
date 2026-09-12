---
status: accepted
---

# A plugin proof-gates its own irreversible apply

A generative rule builds into `generations.stage()` and commits only after `proof` succeeds, and because staging is a context manager the plugin drives inside its own `apply`, core sees one atomic call and never holds a handle on staged state. The gate therefore lives in the plugin, which proves what it built before committing and reports that proof ran. Atomicity reaches one verb call and no further: when an invocation mints a credential and then re-derives a group that consumes it, a failure in the second step leaves the first committed, because minted material cannot be un-minted.
