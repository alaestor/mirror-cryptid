---
tags:
  - type/plan/task
  - scope/design
status: done
spec: []
blocked-by:
  - "[[plan/01-grilling/03-protocol]]"
---

`docs/brainstorming/artifact-model.md` — 1 **OPEN**. The conceptual core: artifacts,
derived vs generative, generations, groups, rules. `principles.md` singles out the
artifact graph as a legibility risk ("if it can't be printed on one screen, it's too
clever") — worth stress-testing directly.

Carries two decisions from [[plan/01-grilling/03-protocol]]: (1) design the
algorithm-compatibility check (paired resident/break-glass credentials must use
compatible algorithms) as a group-policy evaluation, per `docs/protocol.md`
"Algorithm choice is policy, compatibility is protocol"; (2) N-identity support is a
schema-shape consequence, not a special case — make sure the artifact model doesn't
assume exactly one identity anywhere.

# Tasks
- [x] Grill to resolve the OPEN and pressure-test scenarios
- [x] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [x] Update `CONTEXT.md` with any resolved vocabulary
- [x] Write `docs/artifact-model.md`

> [!NOTE]
> Forward notes planted in [[plan/01-grilling/05-schema]] (composition-as-nesting is a
> wishlist, schema UX/feasibility decide the real shape), [[plan/01-grilling/06-state]]
> (non-destructive generation retention, mechanism undecided), and
> [[plan/01-grilling/07-plugins]] (`proof` as a new optional plugin capability alongside
> `probe`). The OPEN item (co-output naming) resolved into a bigger reframe: rules no
> longer have structurally-linked co-outputs at all — see ADR-0009. Algorithm
> compatibility (forward-noted from `03-protocol` as a group-policy evaluation) resolved
> into the new `proof` operation instead — see ADR-0010, and ADR-0006's status update.
