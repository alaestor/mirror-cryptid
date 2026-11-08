---
status: accepted
---

# A plugin proof-gates its own irreversible apply

A generative rule builds into `generations.stage()` and commits only after its proof succeeds. The plugin owns staging and proof; core never holds a handle on staged state. Proof-gating does not make a whole verb call atomic. Each artifact commits atomically, but paired secret/public artifacts require separate renames and can split on interruption. Shared operation identities support recovery, as qualified in [ADR 0040](0040-credential-artifacts-are-addressed-per-side.md).

A later failure does not roll back earlier publication. If an invocation mints a credential and then fails to re-derive a group that consumes it, the credential remains committed.
