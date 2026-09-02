---
tags:
  - type/plan/task
  - scope/schema
status: done
blocked-by: []
---

Make `outputs.<name>.mechanism` a published-menu selection carrying its own arguments, per
[ADR-0078](../../docs/adr/0078-a-mechanism-is-published-in-a-menu-and-names-its-own-arguments.md).

This is core's, not the `age` plugin's, and it lands first: every mechanism answers to it.
The machinery already exists one block over -- `recipes` in `modules/lib/_schema/plugin.nix`
and its refusal in `modules/lib/_schema/schema.nix`. `mechanisms` is its sibling, and the
refusal is the same shape as `groups.*.recipe`'s.

> [!CAUTION]
> `tests/schema/valid/full.nix` and `protocol-v0.1.0.nix` name `paperkey`, `qrencode`, and
> `age-encrypt` today. The moment the menu is checked, an unpublished name is refused -- so
> the menus below are not optional cleanup, they are what keeps the fixtures evaluating.

# Tasks
- [x] `plugin.nix`: `mechanisms = attrsOf deferredModule`, sibling of `recipes`, documented
      as the same unrepresentable-selection argument
      -- landed as `attrsOf (submodule { config; references; })`, not a bare
      `deferredModule`: a mechanism needs to say which of its own `config` paths are
      artifact references before `inputs` can be derived, the same way the plugin-level
      `references` field already does one level up.
- [x] `schema.nix`: refuse a `mechanism` no installed plugin publishes, mirroring the
      `recipe` assertion; the message names the mechanism and what is published
- [x] `outputs.<name>.config`: the publishing plugin's option block, layered as a
      credential's and a landing's already are (ADR-0037)
- [x] `inputs` becomes derived from the artifact references found in `config`, not authored;
      it must still feed `edgesOf` so cycle and dangling-reference refusal keep working
      unchanged
- [x] `pgp` publishes `mechanisms.pgp-paperkey`; `age` publishes `mechanisms.age-encrypt`'s
      menu (config.material/config.recipients only -- the transformation itself is task 02);
      `qrencode` gets its own bare-named plugin, `modules/plugins/_schema/qrencode.nix`,
      composed the same dual way `pgp`/`age`/`ssh` are but with `purposes = [ ]` so no
      credential can ever select `type = "qrencode"`. Its runtime package
      (`cryptid-plugin-qrencode`) is a stub binary that refuses if invoked -- present on
      `$PATH` so the real schema evaluator (`official-plugins`) resolves the mechanism,
      with nothing behind it yet.
- [x] Fixtures: `full.nix` and `protocol-v0.1.0.nix` move to `config`; rename `paperkey` to
      `pgp-paperkey`
- [x] `refused/output-unpublished-mechanism.nix`; `output-dangling-input.nix` now exercises
      a `config` naming an undeclared artifact directly (it always tested exactly this
      shape, just spelled with authored `inputs` before), so no separate fixture was added
- [x] `refused/output-cycle.nix` and `output-dangling-input.nix` still refuse for the same
      reason: both moved to `mechanism`/`config` and still fail on cycle / undeclared name.
