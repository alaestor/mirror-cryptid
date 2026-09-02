---
tags:
  - type/plan/task
  - scope/age
status: todo
blocked-by:
  - "[[plan/12-sealing-host-material/01-mechanisms-become-menu-published]]"
---

Build `age-encrypt` in the existing `age` plugin: private material plus a recipient set in, a
sealed blob out, as an `outputs` target dispatched by `mechanism`.

No new package. The `age` plugin publishes the credential type and this mechanism both,
because the plugin that owns a format owns operations on it
([ADR-0071](../../docs/adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md)).

> [!NOTE]
> Recipients arrive as a **materialized file** -- a group's `recipients.txt` or
> `authorized_keys` -- handed to `rage -R`. The plugin never asks another plugin's `export`
> what a recipient looks like: export vocabularies are convention and deliberately unlike
> each other (`plugins.md`), so reading them would couple `age` to `ssh` and `pgp`. Age
> accepts what age accepts, and an unusable recipient file fails at `apply`, from `rage`.

> [!CAUTION]
> `proof` decrypts, so it needs a recipient's private half. Prefer the cheapest openable one
> -- vault-resident over a token -- and name which was used in the answer. `proof` runs
> inline on every `apply` (ADR-0044); a touch every time is how a feature gets worked around.

# Tasks
- [ ] Schema menu entry: `mechanisms.age-encrypt` declaring `config.material` and
      `config.recipients`, both artifact references
- [ ] Eval refusal: a recipient set with no member the operator can open -- every member
      `host-resident` -- is refused, not warned. It seals a key nobody can open and leaves
      `proof` with nothing to do
- [ ] `apply`: seal with `rage`, requiring `vault-unlocked`, committing only if `proof` passes
- [ ] `proof`: decrypt and compare against the material it claims, cheapest openable recipient
      first, naming it
- [ ] `probe`: compare recorded input generations. Requires nothing -- no crypto, no vault
- [ ] `plan`: never destructive; sealing overwrites nothing
- [ ] `export`: the recipient list and the material's fingerprint
- [ ] `recover`: `rage -d -i … | gpg --import`, recipients rendered as literal age strings
- [ ] Artifact lands at `private/age/<output-name>/<generation>/sealed.age`; filename is the
      plugin's, generation-numbered and collected like any artifact
- [ ] Conformance fixture for the mechanism target shape
