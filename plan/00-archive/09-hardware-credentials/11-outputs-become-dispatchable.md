---
tags:
  - type/plan/task
  - scope/core
status: done
---

Make `outputs` a real verb target. They are declared in the schema today
(`docs/schema.md`'s sketch: `mechanism`, `inputs`, `class`, output-feeding-output) and
`manifest.resolve()` refuses to hand one back, so no mechanism plugin is dispatchable and
the `mechanism` kind has never carried weight.

Core owns this, and builds it before the plugin that needs it exists --
[[plan/00-archive/12-sealing-host-material]] is the first, and one plugin needing an entity first does
not make core's entity that plugin's property. `02` built `landings` on exactly this
reasoning.

# Tasks
- [x] `manifest.resolve()` hands back an `outputs` target; `TYPE_FIELD` already maps it
- [x] Dispatch `describe`/`plan`/`apply`/`probe`/`export`/`recover`/`proof` to the plugin
      named by `mechanism`
- [x] `inputs` resolve to declared artifacts -- credentials, groups, or other outputs -- and
      an unresolvable input is refused at evaluation
- [x] Path derivation and generations for an output, on the terms ADR-0034 and ADR-0026
      already set
- [x] `verify` and garbage collection see outputs; `endangered` does not (an output holds no
      device material)
- [x] Conformance fixtures cover an `outputs`-kind target, the way `08` is doing for
      `landings`

> [!NOTE]
> An output's `type` (schema-evaluator field, path derivation, ADR-0023) and the plugin it
> dispatches to (`mechanism`) are different facts for this one kind -- every other kind's
> `type`/`materializedBy` names both at once, since the plugin that materializes also owns
> the box. `manifest.Target.plugin` is the new single place that distinction lives;
> `plugins.call` and `conformance.load_fixture` read it instead of `target.type`.
>
> `inputs` resolution and cycle detection were already built at the Nix layer
> (`modules/lib/_schema/schema.nix`'s `outputAssertions`) before this task opened; nothing
> here duplicates it. Path derivation and generations needed no new code either -- `home.py`
> and `generations.py` are already generic over `class`/`type`, and an output's `type` was
> already the artifact it transforms (eval.nix), so `resolve()` handing one back was the
> only thing standing between an output and every subsystem that already knows how to
> version and garbage-collect anything else declared.
>
> No mechanism plugin exists (nor did before this task), so there is nothing yet to write a
> real `tests/conformance/*.json` fixture against, the way `08`'s per-plugin fixtures do for
> a plugin that ships. Coverage instead pins the plumbing directly:
> `test_plugins.Invocation.test_an_output_dispatches_to_its_mechanism_not_its_path_type` and
> `test_conformance.Fixture.test_an_output_fixture_dispatches_through_its_mechanism`.
>
> Surfaced a latent bug while removing the `resolve()` refusal: `tests/schema/valid/full.nix`
> (shared by every plugin behaviour suite through `CRYPTID_TEST_MANIFEST`) declares an
> `outputs` block for schema-shape coverage (test_manifest.py). Before this task, an output
> silently mis-dispatched to whatever `type` happened to derive to and nobody noticed because
> `resolve()` refused it outright before dispatch was ever tried through a real target.
> Correcting dispatch made `recovery.render()` (walks `manifest.declared()`, which has always
> included `outputs`) legitimately try `cryptid-plugin-paperkey`/`cryptid-plugin-qrencode`,
> neither of which exists, breaking every plugin-behaviour suite that renders a runbook.
> `test_plugin_{pgp,age,ssh}.py`'s shared `evaluated()` now drops `outputs` from the real
> manifest it reads (`CRYPTID_TEST_MANIFEST` branch only) -- those suites are about one
> credential plugin's own behaviour, not output dispatch, and `test_manifest.py` still sees
> the block unfiltered. `recovery.py`/`cli.refresh()` needed no change: a target's plugin
> being unreachable was already handled there, by design (`refresh()`'s own docstring) --
> the whole document is skipped for that run rather than written partial, which is exactly
> what `test_dispatch.Surface.test_a_runbook_that_cannot_be_written_does_not_fail_the_apply`
> already pinned.
