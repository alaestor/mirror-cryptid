---
status: accepted
---

# Rules may resolve, not decide: mechanical control flow is fine, policy branching isn't

A rule's command sequence must be printable by `cryptid explain` without executing
it, so the runbook and the implementation can never drift. We chose to permit
mechanical control flow within a rule — error handling, existence/prerequisite
checks, dependency resolution — because these collapse to one concrete sequence
for the state cryptid finds, and are needed for `explain` to work at all. What we
disallow is policy branching: a rule inferring *whether or what* to do from
observed conditions (e.g. auto-rotating because a key looks close to expiry).
That decision must be an explicit, declared trigger a human invokes, not
automation cryptid performs on its own judgment. The alternative — letting rules
infer intent from state — would reintroduce the opaque automation this project
exists to avoid, and would make `explain`'s printed commands describe a decision
nobody actually made.

## Considered options

- **No control flow at all.** Rejected: makes ordinary error handling and
  dependency resolution impossible, which every real rule needs.
- **Unrestricted control flow.** Rejected: reintroduces autonomous, opaque
  decision-making — the exact failure mode the legibility invariant forbids.
