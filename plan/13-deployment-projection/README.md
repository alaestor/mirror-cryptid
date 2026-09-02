---
tags:
  - type/plan/segment
  - scope/core
  - scope/schema
blocked-by:
  - "[[plan/12-sealing-host-material]]"
---

Projecting artifacts out of the app home directory into a deployment layout the operator
chooses: "these artifacts, at these paths, under this directory".

Deliberately last in v0.1.0 and deliberately **not yet designed**. What is settled is only
that it is a distinct concept from `outputs`, and why: an `outputs` entry *produces new
material* through a mechanism plugin -- generative, versioned, proof-carrying -- while a
projection produces nothing, names artifacts that already exist, has no proof, is idempotent,
and manifests **outside** the app home. Collapsing them would make "is this thing an
artifact?" unanswerable and would falsify ADR-0034.

`outputs` may originally have been introduced with this job in mind; its purpose has since
drifted toward generative mechanisms, and the two roles have separated.

# Associated Tasks

## Superseding idea, 2026-08-29 — grill this FIRST

The operator's own proposal. Segment 12 has since been grilled and **did not dissolve**:
sealing stays cryptid's, as the `age-encrypt` mechanism, because the operation needs the
opened vault's `secret`-class material
([ADR-0071](../../docs/adr/0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md)).
What survives of the proposal is this segment's own shape, and it may still be much smaller
than a projection block:

> Cryptid answers a **path query**: given an artifact target, hand back the filepath.
> "Export" then stops being a cryptid feature at all — it is an external script that
> asks cryptid where things are and copies, encrypts, or deploys them however the
> operator wants, entirely outside cryptid.

Host-bound secrets become part of the same export problem rather than a separate mechanism.
ADR-0071 refused an external tool because it would need either vault access or raw private
material handed to it — so **the crux to grill is whether a path query to a `secret`-class
artifact, while cryptid holds the vault open, is that same containment break or an
acceptable, explicit, operator-invoked hand-off.** Note that ADR-0071's answer does not
settle this one: sealing is inside cryptid regardless, and the question here is whether the
*sealed* artifact — and any other — can be located by an external script.

The same crux governs the escape hatch `plugins.md` still defers: transforming material
against a public key cryptid never minted (a host's SSH key, a colleague's certificate).
Naming foreign material in the schema is a settled non-goal, so if that case is served at
all it is served here, unproven and unversioned.

Other questions this shape raises: does the query name a generation; is it a verb
(`cryptid path <target>`) or part of `explain`/`state`; does answering it require the vault
open; and what stops the answer from becoming an API nobody can change.
