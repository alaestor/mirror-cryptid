---
tags:
  - type/plan/task
  - scope/core
  - scope/ssh
status: done
blocked-by:
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/05-recipes-in-schema-and-core]]"
---

Move `pgp`, `age`, and `ssh` onto the recipe mechanism 05 built, and delete what it
replaces.

Each plugin publishes its own menu. `ssh` gets the recipe its group actually needs — every
grant in this file is still one its member can use — which is the property
[[plan/00-archive/06-ssh-and-the-plugin-contract/03-prototype-the-ssh-plugin]] found had nowhere to be
declared. Its eval-time refusal of `policy.mutually-encryptable`
(`tests/schema/refused/ssh-group-mutually-encryptable.nix`) should survive the migration as
a consequence of that recipe not being on `ssh`'s menu, rather than as a hand-written
refusal.

Each plugin's `proof` stops branching on what it was handed and becomes per-recipe. This is
where [ADR-0003](../../docs/adr/0003-rules-forbid-policy-branching.md) gets its teeth back:
a branch on the target's shape is exactly the inference naming a recipe removes.

# Tasks
- [x] `pgp`, `age`, `ssh` each publish their recipe menu
- [x] `ssh` gets a group recipe for per-member grant usability, with its proof
- [x] `ssh`'s `mutually-encryptable` refusal falls out of the menu rather than being written
- [x] Per-plugin `proof` implementations become per-recipe, no target-shape branching
- [x] Tests across all three plugins; existing coverage should mostly move, not grow

# Completion notes

`policy.mutually-encryptable` (the boolean) is now deleted outright from `schema.nix` — task
05 kept it alive for `pgp`/`ssh` backward-compat on purpose; now that both read `recipe`
instead, nothing reads the boolean, confirmed by grep before deletion. `pgp` publishes
`recipes.mutually-encryptable = {}` (unqualified, like `age`'s) and its algorithm-
compatibility assertion switched from `!group.policy.mutually-encryptable` to
`group.recipe != "mutually-encryptable"`. `ssh` publishes a **different** recipe name,
`recipes.grant-usable = {}`, not `mutually-encryptable` — "every member is usable as a
recipient alongside every other" is unanswerable for a credential type with no encryption
mode, not merely false, so the old hand-written assertion refusing
`policy.mutually-encryptable` for `ssh` groups is deleted; naming `mutually-encryptable` on
an `ssh` group is now refused generically, the same way any unpublished recipe name is,
because it simply isn't on `ssh`'s menu.

`ssh`'s `group_apply` gained real apply-time gating it never had before: when
`attributes.get("recipe") == "grant-usable"`, it calls `sign.round_trip_members` inside the
`generations.stage()` window before committing, raising `Refused` on failure — mirrors
`age`'s `gated` pattern in `plugin_age/group.py` exactly, same `dict[name, line]` + `home`
signature returning `(bool, reason)`. `pgp`'s `group_apply` gained no such gate, by design:
its `proof` is unconditionally `not-applicable` for every target (its own module docstring
says so), so there is nothing to gate — the recipe there is purely a schema-level algorithm-
compatibility check, same shape as before the migration, not an oversight.

Fixed a latent bug along the way, not scope creep: task 05's schema change made `members`
qualified-entry-shaped (`[{"name": ...}, ...]`) for every plugin's real Nix-evaluated
manifest, but `plugin_pgp` and `plugin_ssh`'s own Python never unwrapped it — it only looked
correct because their unit-test fixtures hand-built `members` as bare strings, bypassing
Nix's coercion. Both gained a `member_names()` helper (mirrors `plugin_age`'s) and wired it
into every call site that reads `attributes["members"]`; real usage through Nix would have
broken before this fix.

**Per-plugin `proof` dispatch stays kind-based (`target["kind"] == "groups"`), not
recipe-based, in all three plugins — deliberate, not a gap in this checkbox.** Reasoning
already settled in task 05's own completion notes, re-confirmed here: `group_proof` is
applicable to every group regardless of which recipe (if any) it selected
([ADR-0043](../../docs/adr/0043-proof-is-mandatory-and-answers-per-target.md) — applicability
is the target's property, not the recipe's), so recipe-keyed dispatch inside `proof` would be
wrong, not merely unnecessary. Since each plugin here publishes exactly one recipe, there is
nothing for a "per-recipe" dispatch table to actually choose between yet; the checklist item
is satisfied by there being no branching *within* a recipe's own proof implementation, not by
eliminating the kind check that routes group vs. credential targets to different functions in
the first place.

Test coverage mostly moved rather than grew, with one legitimate exception: two new
`GatedGroup` tests in `test_plugin_ssh.py` (apply-gates-on-proof succeeding; a lost private
key failing the gate with zero trace left — `self.merged()` still `None` after the refused
`apply`), mirroring `test_plugin_age.py`'s `GatedGroup` class, covering a genuinely new gate
that didn't exist on `ssh` before this task. 349 tests total (up from 347), skipped=57, green
via `PYTHONPATH=src python3 -m unittest discover -s tests -t tests` (run inside `nix shell
nixpkgs#sequoia-sq` for the pgp toolchain). Both `nix build .#checks.x86_64-linux.schema` and
`...unit` green as of the final re-run before commit. `docs/schema.md`,
`docs/artifact-model.md`, and `docs/plugins.md` all updated to drop every remaining
`policy.mutually-encryptable` reference and describe the current three-plugin state
(`age`/`pgp` publish `mutually-encryptable`, `ssh` publishes `grant-usable`).
