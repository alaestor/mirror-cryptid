---
tags:
  - type/plan/task
  - scope/core
  - scope/ssh
status: todo
blocked-by:
  - "[[plan/06-ssh-and-the-plugin-contract/05-recipes-in-schema-and-core]]"
---

Move `pgp`, `age`, and `ssh` onto the recipe mechanism 05 built, and delete what it
replaces.

Each plugin publishes its own menu. `ssh` gets the recipe its group actually needs — every
grant in this file is still one its member can use — which is the property
[[plan/06-ssh-and-the-plugin-contract/03-prototype-the-ssh-plugin]] found had nowhere to be
declared. Its eval-time refusal of `policy.mutually-encryptable`
(`tests/schema/refused/ssh-group-mutually-encryptable.nix`) should survive the migration as
a consequence of that recipe not being on `ssh`'s menu, rather than as a hand-written
refusal.

Each plugin's `proof` stops branching on what it was handed and becomes per-recipe. This is
where [ADR-0003](../../docs/adr/0003-rules-forbid-policy-branching.md) gets its teeth back:
a branch on the target's shape is exactly the inference naming a recipe removes.

# Tasks
- [ ] `pgp`, `age`, `ssh` each publish their recipe menu
- [ ] `ssh` gets a group recipe for per-member grant usability, with its proof
- [ ] `ssh`'s `mutually-encryptable` refusal falls out of the menu rather than being written
- [ ] Per-plugin `proof` implementations become per-recipe, no target-shape branching
- [ ] Tests across all three plugins; existing coverage should mostly move, not grow
