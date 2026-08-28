---
tags:
  - type/plan/task
  - scope/design
status: todo
---

Grill the shape of a deployment projection before building it. Opening position, from the
session that separated it from `outputs`:

- It is **not per-artifact**. The operator's instinct is that a per-artifact output entry is
  the wrong model -- a projection is one declaration describing a whole layout, not N
  declarations that happen to share a destination.
- It has **no proof**, produces no new material, and is safe to re-run.
- It **names a generation**, which is what makes `export --to ./deploy` reproducible and
  diffable rather than a snapshot of whatever happened to be current -- the
  "generation-snapshot-like" quality asked for.
- Its output lands **outside** the app home, which is the one place cryptid's own state
  invariants (ADR-0013, ADR-0015) stop applying. What replaces them there is an open
  question, not an assumed answer.

## Questions to settle
- One named projection or many? Does an operator declare `deployments.<name>` with a set of
  entries, or is there a single implicit layout?
- What is an entry: `artifact -> path`, or a path template over a query (all `public`
  artifacts of type `ssh`, say)? Templating is expressiveness and a way to write a path that
  silently collides.
- Which class may be projected? A `secret`-class artifact leaving the vault into an operator
  directory is the sharpest edge here; is it refused, gated, or merely a finding?
- What happens on re-run when the destination has drifted -- overwrite, refuse, or report?
- Does it name a generation explicitly, or default to current with an override?
- Is it core's, or a plugin's? It touches every plugin's artifacts and produces none, which
  argues core.

# Tasks
- [ ] Settle the shape with the operator
- [ ] Write the ADR
- [ ] File the implementation tasks
