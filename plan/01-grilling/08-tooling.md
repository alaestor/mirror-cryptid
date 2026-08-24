---
tags:
  - type/plan/task
  - scope/design
status: todo
spec: []
blocked-by:
  - "[[plan/01-grilling/07-plugins]]"
---

`docs/brainstorming/tooling.md` — zero **OPEN** markers. Tool selection, pinning,
Nix's role, recovery without Nix. Same treatment as `principles.md`: grill briefly
for hidden assumptions even though nothing is flagged.

Carries two corrections from [[plan/01-grilling/07-plugins]]:

1. The legacy-migration table maps `scripts/workflows/*` to "declared workflows with
   property selectors." That feature doesn't exist anymore — `07-plugins` rejected
   schema-declared workflows and property-based filtering in core entirely. The
   migration story for those scripts is multi-target `plan`/`apply`/`proof` invocations,
   plus an external script querying the schema directly for anything genuinely
   property-based. Update the table row when writing `docs/tooling.md`.
2. The draft states the plugin interface as settled "JSON in, JSON out." `plugins.md`
   narrowed this to a constraint only — language-agnostic, subprocess-based — leaving
   exact serialization to discover during implementation. Reconcile the wording rather
   than re-asserting JSON specifically without re-deriving why it's needed now.

# Tasks
- [ ] Grill for hidden assumptions and edge cases
- [ ] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [ ] Update `CONTEXT.md` with any resolved vocabulary
- [ ] Write `docs/tooling.md`
