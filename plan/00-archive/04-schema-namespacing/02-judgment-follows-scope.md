---
tags:
  - type/plan/task
  - scope/core
status: done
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
- [x] `schema.nix`: drop the `algorithm` equality check; keep the option
- [x] `pgp.nix`: assert `mutually-encryptable` over its own members' `config.algorithm`
- [x] `verify.py`: `facts` is `exists`; drop `algorithm_agrees` and `expiry_is_not_imminent`
- [x] `plugin_pgp.py`: return both as `Finding`s from `probe`
- [x] `docs/plugins.md`'s `facts` description already says `exists` alone — verify it matches
- [x] `tests/schema/refused/group-incompatible-algorithms.nix` still fails to evaluate

`nix flake check` is green (`checks.schema`, `checks.unit`, `checks.format` all pass). Core's
`verify.check` no longer judges `algorithm`/`expiry` at all — it just wraps whatever
`Finding`s `probe` returns (`verify.plugin_findings`). `plugin_pgp.probe` now judges both
itself, using its own `now`/`WARNING_WINDOW`, and returns `{"level", "message"}` entries
under a new `findings` key; `facts` shrank to `{"exists": bool}` in the wire response.

The `Agreement`/`Expiry` test classes in `tests/test_verify.py` moved to a new `Judgment`
class in `tests/test_plugin_pgp.py`, driven through `run_verb` (in-process) rather than
`verify.run` (subprocess): the judgment now happens inside the plugin subprocess core
spawns for `probe`, so a test that wants to move the clock has to patch `plugin_pgp.now`
in the process that actually calls it, which only an in-process call reaches.
