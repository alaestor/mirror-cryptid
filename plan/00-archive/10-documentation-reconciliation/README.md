---
tags:
  - type/plan/segment
  - scope/docs
blocked-by:
  - "[[plan/00-archive/09-hardware-credentials]]"
---

A review-and-normalize pass over `docs/` and every ADR, run once the vocabulary has
finished moving.

The immediate debt is
[ADR-0048](../../docs/adr/0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md),
which retired **rule** in favour of **recipe**. That decision landed the term where it is
authoritative — `CONTEXT.md`, `docs/artifact-model.md`'s definitional section, and
`docs/plugins.md` in full — and deliberately left the scattered uses alone: roughly fifteen
in `artifact-model.md`'s prose, more across `schema.md`, `state.md`, and a dozen ADRs, plus
`0003-rules-forbid-policy-branching.md` whose *title* carries the retired word. Mass
micro-editing is a refactor, not a design decision, and doing it inside the segment that
made the decision would have buried the decision in the diff.

But the segment is not only that sweep, and should not be scoped as one. The vocabulary
debt is the occasion; the job is a review. Six segments of decisions have landed against
documents written before most of them, and the failure this whole redesign exists to
correct is prose drifting from the thing it describes. So: read `docs/` against the tree
and against the ADR log, and find what is stale, contradictory, duplicated, or missing.
Earlier passes have found real defects this way — a doc claiming a mechanism the tree never
grew, an ADR read backwards by a later task — and those are worth more than the renames.

Scope it when it is opened, not now. What it will want:

- The `rule` → `recipe` sweep, including ADR-0003's filename and body.
- A drift audit: every `docs/` claim checked against the tree, every ADR checked against
  what superseded or amended it.
- Terminology consistency against `CONTEXT.md`, in both directions — terms the docs use
  that the glossary lacks, and glossary entries nothing uses.
- Whatever the audit turns up, which is the point of running it.

> [!NOTE]
> Placed after [[plan/00-archive/09-hardware-credentials]] on purpose. Segments 07 through 09 will each
> move the vocabulary further — device doubles, provisioning, hardware credentials — and a
> normalization pass run before them is a pass that runs twice.

# Associated Tasks

## Audit follow-up

This audit missed the hardware double because it started from `docs/` and ADRs, then looked
for stale prose. Nothing in either named the double, so the audit never had a reason to
inspect it. Future audits must inventory shipped flake apps and checks before reviewing the
documentation that describes them.
