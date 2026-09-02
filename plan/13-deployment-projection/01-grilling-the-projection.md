---
tags:
  - type/plan/task
  - scope/design
status: done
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
- [x] Settle the shape with the operator -- grilled 2026-09-02; the projection block did
      **not** survive it
- [x] Write the ADR --
      [ADR-0079](../../docs/adr/0079-cryptid-answers-a-path-query-and-does-not-export.md)
      (the query replaces the projection) and
      [ADR-0080](../../docs/adr/0080-a-plugin-publishes-a-role-vocabulary-for-the-files-it-writes.md)
      (the role vocabulary that lets it answer a file)
- [x] File the implementation tasks -- `02`, `03`, `04`

# What the grilling settled

Every question above was answered by *not building the projection*. There is no
`deployments.<name>` block, no copying verb, and no layout: cryptid answers a **path query**
and export is a script the operator writes. So --

- *One named projection or many? What is an entry? Templating?* -- moot; there is no
  declaration to name or template.
- *Which class may be projected?* -- `secret` is answerable, while the vault is open, and is
  in fact the primary case. The confidentiality boundary is the vault, not cryptid's process.
- *Drift on re-run?* -- moot; cryptid writes nothing outside the app home, so there is
  nothing of its own out there to drift.
- *Generation explicit or defaulted?* -- newest by default, an explicit one on request, and
  a way to list what exists. The current generation is *the* artifact; older ones are backup
  and posterity.
- *Core's or a plugin's?* -- core resolves the target, the generation, and the path; the
  owning plugin contributes only the role vocabulary naming the files in its own box.

Two facts found during the grilling did most of the work: `private/` outlives an invocation
once `vault open` succeeds, so a path to a secret is not a containment break the operator
has not already made; and every credential box holds several plugin-named files, so a query
that answers a file needs a role and cannot just pick one.
