---
tags:
  - type/plan/segment
  - scope/core
  - scope/schema
blocked-by:
  - "[[plan/12-host-material-rekeying]]"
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

The operator's own proposal, and it likely collapses both this segment and
[[plan/12-host-material-rekeying]] into something much smaller:

> Cryptid answers a **path query**: given an artifact target, hand back the filepath.
> "Export" then stops being a cryptid feature at all — it is an external script that
> asks cryptid where things are and copies, encrypts, or deploys them however the
> operator wants, entirely outside cryptid.

Host-bound secrets become part of the same export problem rather than a separate mechanism.
The rekeying plugin (ADR-0071) exists because an external tool would need either vault access
or raw private material handed to it — so **the crux to grill is whether a path query to a
`secret`-class artifact, while cryptid holds the vault open, is that same containment break
or an acceptable, explicit, operator-invoked hand-off.** If it is acceptable, ADR-0071 wants
revisiting and segment 12 probably dissolves; if not, the query is `public`-only and rekeying
survives for the secret half.

Other questions this shape raises: does the query name a generation; is it a verb
(`cryptid path <target>`) or part of `explain`/`state`; does answering it require the vault
open; and what stops the answer from becoming an API nobody can change.
