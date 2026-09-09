---
tags:
  - type/plan/task
  - scope/schema
  - scope/core
blocked-by:
  - "[[plan/00-archive/13-the-path-query/03-the-path-verb]]"
---

Close the gap `03` left open, per
[ADR-0081](../../docs/adr/0081-a-landing-is-addressed-per-side-not-per-pairing.md): a
landing is the one artifact `path` refuses, because `landings.<credential>.<device>`
carries no `class` of its own. Split it into two declared names, one per side, so a
landing resolves through the same `attributes["class"]` lookup as everything else.

# Tasks
- [x] `modules/lib/_schema/eval.nix`: flatten `landings.<credential>.<device>` to
      `.secret`/`.public` (or `.public` alone where the plugin's landing has no secret
      side), each carrying its own `class` and its own single filename
- [x] `plugin_age`: declare `STUB` as the `.secret` file, `recipient.txt` as `.public`;
      `landing.json` stays plugin-internal, never a declared name
- [x] `plugin_pgp`: declare `landing.json` as the `.public` file; no `.secret` name at all
- [x] `src/cryptid/path.py`: delete the landing refusal and its comment -- no
      landing-specific case should remain
- [x] Confirm the underlying `landingRecipes` write stays one atomic commit per apply;
      splitting the name must not split the recipe
- [x] Unit tests: `path` against both sides of an age landing and the one side of a pgp
      landing, plus the now-removed refusal case deleted from `tests/test_path.py`
- [x] `CONTEXT.md`: **Landing** notes the per-side split; **Path query** drops the
      "every declared artifact" hedge it no longer needs
- [x] `docs/usage-guide.md`: extend the export script section with a landing example if
      one is worth showing
