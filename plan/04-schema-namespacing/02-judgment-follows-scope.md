---
tags:
  - type/plan/task
  - scope/core
status: todo
blocked-by: "[[plan/04-schema-namespacing/01-config-block-and-shared-base]]"
---

Move the checks that judge plugin-owned fields into the plugin, per
[ADR-0038](../../docs/adr/0038-judgment-follows-scope.md). Core's shared `facts` shrinks to
`exists`; `algorithm_agrees` and `expiry_is_not_imminent` become findings the plugin returns
from `probe`, which is the channel ADR-0036 already requires.

`groups.policy.mutually-encryptable` stays a core *option* — how strict a group must be is
the operator's policy in cryptid's vocabulary — but the assertion moves into the pgp
plugin's `schema` module, which already receives every credential. It must stay an
evaluation-time refusal.

> [!CAUTION]
> `verify.py`'s warning threshold constant moves with `expiry_is_not_imminent`. Leaving it
> behind leaves core with an opinion about a field it no longer reads.

# Tasks
- [ ] `schema.nix`: drop the `algorithm` equality check; keep the option
- [ ] `pgp.nix`: assert `mutually-encryptable` over its own members' `config.algorithm`
- [ ] `verify.py`: `facts` is `exists`; drop `algorithm_agrees` and `expiry_is_not_imminent`
- [ ] `plugin_pgp.py`: return both as `Finding`s from `probe`
- [ ] `docs/plugins.md`'s `facts` description already says `exists` alone — verify it matches
- [ ] `tests/schema/refused/group-incompatible-algorithms.nix` still fails to evaluate
