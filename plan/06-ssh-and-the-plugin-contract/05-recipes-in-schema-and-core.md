---
tags:
  - type/plan/task
  - scope/core
status: todo
blocked-by:
  - "[[plan/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks]]"
---

Land the recipe mechanism:
[ADR-0048](../../docs/adr/0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md).
This is the segment's largest change and touches the schema, core, and all three plugins,
so it is split from [[plan/06-ssh-and-the-plugin-contract/06-migrate-the-plugins-to-recipes]]
— this task builds the mechanism against `age`'s existing `mutually-encryptable` and leaves
the other two plugins alone.

A plugin's schema module publishes its menu of named recipes. A group names the recipe that
materializes it; a credential's recipe is derived from its `type` and `purpose` the way
`materializedBy` already is ([ADR-0042](../../docs/adr/0042-any-declared-artifact-is-a-verb-target.md)),
never written down. Selecting a recipe a plugin does not publish is refused at evaluation
time, which is the whole reason the menu lives in the schema module rather than in
`describe`.

A recipe takes arguments, so `members` becomes a list of qualified ingredient entries rather
than bare names, with the qualifying schema contributed by the recipe. Keep the bare-name
form working: an entry that is just a reference is an ingredient with no arguments, and
every existing fixture should evaluate unchanged.

> [!CAUTION]
> Do **not** invent SSH's `authorized_keys` option vocabulary here. ADR-0048 settles only
> where options belong; the options themselves are their own task, backed by
> [[plan/06-ssh-and-the-plugin-contract/research-ssh-ecosystem]]'s cluster 2.

`proof` dispatches on the target's selected recipe; a target with no recipe uses the
plugin's own. A recipe's `apply` commits only if that recipe's proof succeeds, which is
[ADR-0044](../../docs/adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md) reworded
rather than a new gate — `policy.mutually-encryptable`'s apply-time job
([ADR-0046](../../docs/adr/0046-mutually-encryptable-gates-a-groups-apply-on-a-proof.md))
should end up as a consequence of the general rule rather than its own code path.

# Tasks
- [ ] Schema: a plugin module publishes named recipes; a group selects one; an unpublished
      name is refused at eval time, with a fixture under `tests/schema/refused/`
- [ ] Schema: `members` accepts qualified ingredient entries, bare names still evaluate
- [ ] A credential's recipe derives from `type` and `purpose`, never declared
- [ ] Core: the selected recipe travels in the manifest; `proof` dispatches on it
- [ ] Core: a recipe's `apply` gates on that recipe's proof, generally
- [ ] `age`'s `mutually-encryptable` becomes a published recipe and its special-case
      apply-time gating is deleted rather than kept alongside
- [ ] `docs/schema.md` gains the recipe and ingredient syntax
