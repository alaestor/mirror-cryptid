---
status: accepted
---

# A group's encryption recipe gates its apply on a proof

The `mutually-encryptable` recipe asserts that every member of a group can be a recipient alongside every other member, and an evaluation-time equality check over declared `algorithm` strings only compares what was declared. A group that selects the recipe therefore commits its materialization only if `proof` against that materialization succeeds, which for `age` means asking the tool rather than reimplementing a compatibility table, since age enforces the property through stanza labels itself. Gating every group's apply was rejected, because a group with no encryption to attempt would be gated on a check that always answers `not-applicable`, and a vacuous gate teaches operators to ignore it.
