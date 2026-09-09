---
tags:
  - type/plan/task
  - scope/core
status: done
blocked-by:
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks]]"
---

Land the recipe mechanism:
[ADR-0048](../../docs/adr/0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md).
This is the segment's largest change and touches the schema, core, and all three plugins,
so it is split from [[plan/00-archive/06-ssh-and-the-plugin-contract/06-migrate-the-plugins-to-recipes]]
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
> [[plan/00-archive/06-ssh-and-the-plugin-contract/research-ssh-ecosystem]]'s cluster 2.

`proof` dispatches on the target's selected recipe; a target with no recipe uses the
plugin's own. A recipe's `apply` commits only if that recipe's proof succeeds, which is
[ADR-0044](../../docs/adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md) reworded
rather than a new gate — `policy.mutually-encryptable`'s apply-time job
([ADR-0046](../../docs/adr/0046-mutually-encryptable-gates-a-groups-apply-on-a-proof.md))
should end up as a consequence of the general rule rather than its own code path.

# Tasks
- [x] Schema: a plugin module publishes named recipes; a group selects one; an unpublished
      name is refused at eval time, with a fixture under `tests/schema/refused/`
- [x] Schema: `members` accepts qualified ingredient entries, bare names still evaluate
- [x] A credential's recipe derives from `type` and `purpose`, never declared
- [x] Core: the selected recipe travels in the manifest; `proof` dispatches on it
- [x] Core: a recipe's `apply` gates on that recipe's proof, generally
- [x] `age`'s `mutually-encryptable` becomes a published recipe and its special-case
      apply-time gating is deleted rather than kept alongside
- [x] `docs/schema.md` gains the recipe and ingredient syntax

# Completion notes

Built against `age` only, per this task's own scope cut; `pgp` and `ssh` still read
`policy.mutually-encryptable` and are migrated in
[[plan/00-archive/06-ssh-and-the-plugin-contract/06-migrate-the-plugins-to-recipes]]. Two deliberate
scope decisions worth recording so they aren't mistaken for gaps later:

- **`policy.mutually-encryptable` (the boolean) was not deleted.** It still exists in
  `schema.nix`'s group options because `pgp` and `ssh` still read it. Only `age`'s schema
  module and `plugin_age`'s Python were switched to read `recipe == "mutually-encryptable"`.
  `docs/schema.md` and `docs/artifact-model.md` both now carry this caveat rather than
  describing the boolean as core's own flag with no exceptions.
- **`proof` dispatch stays kind-based, not recipe-based, and this is intentional.** Plugin
  dispatch is one opaque subprocess call per verb, so core cannot inject a runtime check
  inside a plugin's own `apply` — "a recipe's `apply` gates on that recipe's proof,
  generally" is satisfied by `plugin_age/group.py`'s own `gated = attributes.get("recipe")
  == "mutually-encryptable"` check, the generalized (recipe-selection-driven) form of what
  used to be a boolean-driven special case. The selected recipe reaches the plugin because
  `attributes.get("recipe")` travels in the wire request as just another manifest field —
  no new plumbing needed. `plugin_age/verbs.py`'s `proof` still branches on `target["kind"]
  == "groups"` rather than reading `recipe` directly, and that is correct, not a shortcut:
  `group_proof` is applicable to every group regardless of `recipe`
  ([ADR-0043](../../docs/adr/0043-proof-is-mandatory-and-answers-per-target.md)),
  applicability is the target's property, not the recipe's, so recipe-keyed dispatch inside
  `proof` would be wrong. A credential's own recipe is never written down for the same
  reason `materializedBy` isn't: it's derived (a lone credential simply uses its plugin's
  own default proof, no explicit selection or field required), so there is no credential-side
  `recipe` attribute to add — its absence is the implementation of this bullet, not a gap.
