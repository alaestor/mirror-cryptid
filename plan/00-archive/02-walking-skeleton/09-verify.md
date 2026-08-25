---
tags:
  - type/plan/task
  - scope/core
status: done
blocked-by:
  - "[[plan/02-walking-skeleton/08-pgp-primary]]"
---

`verify` is the three-way diff between **declared** (the schema — what should exist),
**recorded** (on-disk state — what we believe we did), and **observed** (probing the
filesystem and the certificates — what actually is). See
[artifact-model.md](../../docs/artifact-model.md#verify).

> [!IMPORTANT]
> **The record is a cache, never the authority.** When recorded disagrees with observed
> but both agree with declared, `verify` heals the record itself — that's rebuilding a
> cache from its authoritative source, mechanical resolution, not a policy branch, and so
> it stays inside what
> [ADR-0003](../../docs/adr/0003-rules-forbid-policy-branching.md) permits. When observed
> disagrees with **declared**, `verify` only *reports*; that's a real problem needing a
> human `plan`/`apply` decision, and healing it silently would be exactly the policy
> branching that ADR forbids.

Cheap, touchless, and safe to run constantly. If any part of `verify` acquires a hardware
touch or a confirmation prompt, something has been built in the wrong place.

Losing the records must be annoying, not fatal. Test that directly: delete the metadata
files and confirm `verify` rebuilds them from observation. In a system whose entire
purpose is redundancy, state that can desync into unrecoverability would be an own goal.

Several of `verify`'s checks have nothing to diff against yet in this segment — there are
no groups to materialize and no exposure-tier policy with a second member to violate.
Build the checks that apply to one credential and leave the rest as the natural shape they
belong in; don't stub them into something a later segment has to unpick.

# Tasks
- [x] Three-way declared/recorded/observed diff over `probe`
- [x] Record self-heals on recorded-vs-observed drift
- [x] Declared-vs-observed drift reported, never healed
- [x] Every declared artifact exists
- [x] No `secret` artifact exists outside the vault
- [x] No expiry closer than its warning threshold
- [x] Deleted-records recovery test
- [x] Touchless and promptless, asserted
