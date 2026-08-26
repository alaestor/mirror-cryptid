---
tags:
  - type/plan/task
  - scope/core
status: done
blocked-by:
  - "[[plan/05-age-and-joint-operations/02-groups-as-targets]]"
---

Add the seventh verb. This is a contract change to the plugin wire protocol, which is why
the segment grilled before touching it.

[ADR-0043](../../docs/adr/0043-proof-is-mandatory-and-answers-per-target.md) makes `proof`
mandatory and its answer tri-state: `proved`, `failed`, or `not-applicable`, each with a
reason. Applicability is the target's property, never the plugin's, so a plugin declines by
saying so rather than by not shipping an implementation. `plugin_pgp` answers
`not-applicable` for its lone certify-only primary and explains why, which is the same
reason its module docstring already gives
([ADR-0030](../../docs/adr/0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md)).

Core walks the composition graph; a plugin never recurses. Reading a group's declared
members out of the manifest is not recursion.

> [!NOTE]
> The gate on `apply` belongs to the *plugin*, not to core
> ([ADR-0044](../../docs/adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md)):
> `generations.stage()` is driven inside a plugin's `apply` and core holds no handle on
> staged state. Do not add a two-phase apply. Core cannot enforce the gate, and that is a
> named cost the conformance harness picks up after the third plugin.

# Tasks
- [x] `VERBS` grows to seven; `plugins.py`'s docstring records the second deliberate growth
      and its reason
- [x] A `Proof` result type parsing the tri-state and its reason, refusing anything else
- [x] Core's graph walk: proving a group proves its members first, then the group
- [x] `cryptid proof TARGET...` — `plan` first for the budget, then a `Session`, no
      `--yes`, non-zero exit on `failed` only
- [x] `plugin_pgp.proof()` answering `not-applicable`, and its `plan` unchanged
- [x] Tests: tri-state parsing; a malformed answer is a `PluginError`; traversal order;
      `not-applicable` does not fail the invocation; `proof` refuses when the vault cannot
      be opened
