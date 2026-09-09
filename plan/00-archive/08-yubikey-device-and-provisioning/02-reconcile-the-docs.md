---
tags:
  - type/plan/task
  - scope/yubikey
  - scope/schema
status: done
blocked-by:
  - "[[plan/00-archive/08-yubikey-device-and-provisioning/01-grilling-declarative-provisioning-and-the-secrets-file]]"
---

Bring `docs/` up to what ADR-0056 through ADR-0059 decided. Split out from the grilling task
rather than folded into it: the session that produced the ADRs had no context left to patch
prose it had not read, and patching a doc unread is exactly the drift this project's
documentation discipline exists to prevent.

Read the file before you patch it. `docs/artifact-model.md` in particular was not read
during the grilling, and it is the doc most likely to disagree -- it assumes an artifact has
an output, and a materialization derived from declarations that carry no member list is a
shape it may not currently describe.

> [!NOTE]
> Two things the grilling settled in prose, with no ADR, that have nowhere else to land:
> the device uses the credential verb contract unchanged, with `proof` meaning "the stored
> secret authenticates" at the cost of a retry decrement rather than a touch; and **core**
> annotates a reset with the names of credentials declaring that device, because
> enumerating them inside the device plugin is the hub behaviour `plugins.md` forbids.

# Tasks
- [x] ADR-0019 carries an "Amended by ADR-0057" header -- done already; do not re-litigate
      it, and do **not** add a superseded-by header, ADR-0057 explicitly preserves 0019's
      decision. ADR-0019's `requires:`-resolves-from-the-open-vault clause predates ADR-0049
      and is left for [[plan/00-archive/10-documentation-reconciliation]]'s drift audit.
- [x] `docs/artifact-model.md` -- device secrets as generative artifacts; the derived
      materialization; reconcile with whatever it currently assumes about outputs
- [x] `docs/plugins.md` -- device verbs and `proof`'s retry cost; producers and constraints;
      core's reset annotation; the materialization's place beside device secrets
- [x] `docs/schema.md` -- `provision.<applet>` contents (policy fields, `pins.<name>`
      producers), the derived materialization, and the refusals: unselected producer,
      producer output failing its constraint
- [x] `docs/state.md` -- per-applet secret records and where the materialized file lands
- [x] `CONTEXT.md` -- *device secret* updated for per-applet granularity, *materialization*
      if absent, *producer*, and provisioning-as-wipe against the existing *provisioning*
      entry
- [x] Add refusal fixtures under `tests/schema/refused/` for the new refusals, or state in
      `docs/schema.md` that they land with the device plugin -- the file already carries
      that exception for ADR-0054's two, and the list must not quietly grow untested entries
