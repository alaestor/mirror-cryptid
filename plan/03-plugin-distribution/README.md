---
tags:
  - type/plan/segment
  - scope/nix
  - scope/core
blocked-by: []
---

Make a plugin a *package*, and make cryptid's own plugins compose the way a stranger's
does. Today a plugin contributes two things by two different routes — an executable found
on `$PATH`, and a schema module path baked into the generated evaluator — and only the
first of those a third party can actually satisfy. That asymmetry is the whole subject of
this segment.

The segment starts with grilling because this is a contract change, not an
implementation. `docs/plugins.md` owns the verb contracts and `docs/schema.md` owns the
`type` enum's derivation; both move if the registration channel moves, and moving them by
writing code first is how prose drifts from the thing it describes.

This was blocked on segment 02 rather than on any one task in it: the manual recovery
walkthrough is a verdict on the current build, and repackaging how plugins are found before
that verdict lands would make a failure ambiguous between the recovery prose and the new
packaging. That walkthrough was performed and the segment was archived, so the block is
cleared and this segment is ready to start.

# Associated Tasks

%% LANDMARK %%
