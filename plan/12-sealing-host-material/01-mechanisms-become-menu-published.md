---
tags:
  - type/plan/task
  - scope/schema
status: todo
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
- [ ] `plugin.nix`: `mechanisms = attrsOf deferredModule`, sibling of `recipes`, documented
      as the same unrepresentable-selection argument
- [ ] `schema.nix`: refuse a `mechanism` no installed plugin publishes, mirroring the
      `recipe` assertion; the message names the mechanism and what is published
- [ ] `outputs.<name>.config`: the publishing plugin's option block, layered as a
      credential's and a landing's already are (ADR-0037)
- [ ] `inputs` becomes derived from the artifact references found in `config`, not authored;
      it must still feed `edgesOf` so cycle and dangling-reference refusal keep working
      unchanged
- [ ] `pgp` publishes `mechanisms.pgp-paperkey`; `qrencode` gets a menu somewhere it can live
      before its plugin exists -- decide where, since it is owned by no format
- [ ] Fixtures: `full.nix` and `protocol-v0.1.0.nix` move to `config`; rename `paperkey` to
      `pgp-paperkey`
- [ ] `refused/output-unpublished-mechanism.nix`, and a refused fixture for a `config` naming
      an undeclared artifact
- [ ] Check `refused/output-cycle.nix` and `output-dangling-input.nix` still refuse for the
      same reason once `inputs` is derived
