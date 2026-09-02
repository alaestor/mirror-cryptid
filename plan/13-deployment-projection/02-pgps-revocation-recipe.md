---
tags:
  - type/plan/task
  - scope/plugins
status: todo
blocked-by:
  - "[[plan/13-deployment-projection/01-grilling-the-projection]]"
---

Move `pgp`'s revocation certificate out of the credential's public box and into its own
recipe-published output, per
[ADR-0080](../../docs/adr/0080-revocation-is-a-recipe-published-artifact-not-a-role.md). It
lands before the `path` verb, which needs every box to hold exactly one file and today
`pgp`'s public box holds two (`cert.pgp`, `revocation.pgp`).

The shape is `age-encrypt`'s (ADR-0071, ADR-0078): a recipe/mechanism whose `config`
declares one reference -- the certification credential -- and whose one output is one file,
`revocation.pgp`, in its own `public`-class box, with its own generation history. Core does
not gain a new verb or a contract bump; this is ordinary schema and an ordinary plugin
recipe, the same machinery `age-encrypt` already exercises.

# Tasks
- [ ] `plugin_pgp/constants.py`: drop `REVOCATION` from the credential's own file list;
      it becomes the output file of the new recipe instead
- [ ] `plugin_pgp/verbs.py`, `mint.py`: stop writing `revocation.pgp` into the credential's
      public box at mint time
- [ ] A new recipe (naming it is part of this task -- `revoke`, `revocation`, or similar)
      that takes the credential as a declared reference and produces `revocation.pgp` as
      its own output artifact, with `plan`/`apply`/`probe`/`proof` the same shape
      `age-encrypt` gives `mechanism.py`
- [ ] `docs/schema.md`, `docs/plugins.md`: the new recipe/output entry, next to
      `mutually-encryptable`'s and `age-encrypt`'s own
- [ ] Migration note for any existing on-disk `revocation.pgp` under a credential's public
      box -- there is no live deployment yet (pre-v0.1.0), so a note that the shape changed
      is enough; no migration code
- [ ] Unit tests: the new recipe's `plan`/`apply`/`probe`, and that `pgp`'s public box now
      holds exactly `cert.pgp`
- [ ] Conformance: the new recipe is part of the fake tier, the same reasoning
      `mutually-encryptable` already has a fixture for
