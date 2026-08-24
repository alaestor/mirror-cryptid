---
tags:
  - type/plan/task
  - scope/core
status: todo
spec: []
blocked-by:
  - "[[plan/02-walking-skeleton/08-pgp-primary]]"
---

The legibility machinery. This is the payoff for everything
[principles.md](../../docs/principles.md) constrains, and it is built now rather than
later because retrofitting command-printing onto rules written without it is how it ends
up drifting.

```
cryptid explain alice/primary rotate
cryptid plan --print-commands alice/primary
```

…print the rule, its inputs, its outputs, and **the literal commands it would run** —
real `sq` invocations with real paths and real fingerprints substituted in. This is only
possible because rules resolve rather than decide
([ADR-0003](../../docs/adr/0003-rules-forbid-policy-branching.md)): mechanical control
flow still collapses to one concrete sequence for the state at hand, so `explain` never
has to guess which branch a rule would have taken. If you find yourself wanting `explain`
to show alternatives, a rule has grown a policy branch and the rule is the bug.

`RECOVERY.md` is a **derived artifact** generated from the actual rule definitions,
written to the plaintext half of the app home directory, regenerated on every
state-mutating invocation
([ADR-0004](../../docs/adr/0004-generated-documentation-never-hand-maintained.md)). Prose
written once and forgotten is how the legacy protocol document and the legacy scripts
drifted apart in the first place.

> [!CAUTION]
> `RECOVERY.md` must never mention cryptid. No "run the dispatcher," no "re-evaluate this
> flake," nothing that only makes sense inside cryptid's own machinery. Plain shell,
> tools by their ordinary names, how to open the container, where the key material is,
> which commands decrypt and sign. The invariant binds the *instructions*, not toolchain
> availability — whether `sq` is reachable in five years is the deployment's problem, not
> this repo's
> ([ADR-0017](../../docs/adr/0017-recovery-invariant-binds-instructions-not-toolchain-availability.md)).

The acceptance test writes itself, and it is the one that matters most in this segment:
**follow the generated `RECOVERY.md` by hand, with cryptid unavailable, and get the key
material out.** No-lock-in becomes demonstrable rather than aspirational, or it doesn't.

> [!NOTE]
> **RISK, accepted not solved:** hand edits made outside cryptid — which no-lock-in
> requires to keep working — leave `RECOVERY.md` stale until the next state-mutating run.
> Detecting that drift would mean cryptid noticing edits it is supposed to tolerate.

# Tasks
- [ ] `cryptid explain <target> <operation>` printing rule, inputs, outputs, literal commands
- [ ] `plan --print-commands`
- [ ] `RECOVERY.md` generated from rule definitions, regenerated on every mutating invocation
- [ ] Generated prose names tools directly and never mentions cryptid
- [ ] Manual recovery walkthrough performed with cryptid unavailable
