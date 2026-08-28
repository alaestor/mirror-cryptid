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
