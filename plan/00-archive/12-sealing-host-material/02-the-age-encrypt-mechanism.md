---
tags:
  - type/plan/task
  - scope/age
status: done
blocked-by:
  - "[[plan/00-archive/12-sealing-host-material/01-mechanisms-become-menu-published]]"
---

Build `age-encrypt` in the existing `age` plugin: private material plus a recipient set in, a
sealed blob out, as an `outputs` target dispatched by `mechanism`.

No new package. The `age` plugin publishes the credential type and this mechanism both,
because the plugin that owns a format owns operations on it
([ADR-0071](../../docs/adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md)).

> [!NOTE]
> Recipients arrive as a **materialized file** -- a group's `recipients.txt` or
> `authorized_keys` -- handed to `age -R`. The plugin never asks another plugin's `export`
> what a recipient looks like: export vocabularies are convention and deliberately unlike
> each other (`plugins.md`), so reading them would couple `age` to `ssh` and `pgp`. Age
> accepts what age accepts, and an unusable recipient file fails at `apply`, from `age`.

> [!CAUTION]
> `proof` decrypts, so it needs a recipient's private half. Prefer the cheapest openable one
> -- vault-resident over a token -- and name which was used in the answer. `proof` runs
> inline on every `apply` (ADR-0044); a touch every time is how a feature gets worked around.

# Tasks
- [x] Schema menu entry: `mechanisms.age-encrypt` declaring `config.material` and
      `config.recipients`, both artifact references
- [x] Eval refusal: a recipient set with no member the operator can open -- every member
      `host-resident` -- is refused, not warned. It seals a key nobody can open and leaves
      `proof` with nothing to do
- [x] `apply`: seal with `age`, requiring `vault-unlocked`, committing only if `proof` passes
- [x] `proof`: decrypt and compare against the material it claims, cheapest openable recipient
      first, naming it
- [x] `probe`: compare recorded input generations. Requires nothing -- no crypto, no vault
- [x] `plan`: never destructive; sealing overwrites nothing
- [x] `export`: the recipient list and the material's fingerprint
- [x] `recover`: `age -d -i …`, recipients rendered as literal age strings or SSH private
      keys, whichever kind of recipient this was sealed to
- [x] Artifact lands at `private/<material's-artifact-type>/<output-name>/<generation>/sealed.age`
      -- the *material's own* type (ADR-0023's "an output's directory follows the artifact
      it transforms"), not `private/age/...` unconditionally; e.g. sealing a PGP subkey
      lands under `private/pgp/<output-name>/...`. Filename is the plugin's,
      generation-numbered and collected like any artifact
- [x] Conformance fixture for the mechanism target shape
