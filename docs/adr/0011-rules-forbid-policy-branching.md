---
status: accepted
---

# Rules forbid policy branching

`explain` must print a rule's command sequence without running it, so mechanical control flow like error handling, existence checks, and dependency resolution is allowed because it collapses to one concrete sequence for the state cryptid finds. A rule may not branch on policy, inferring whether or what to do from what it observes, because that judgment belongs to an operator invoking an explicit trigger. Without the rule, the printed runbook and the executed sequence drift.
