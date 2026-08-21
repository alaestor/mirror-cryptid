---
tags:
  - type/plan/task
  - scope/design
status: done
spec: []
blocked-by:
  - "[[plan/01-grilling/02-threat-model]]"
---

`docs/brainstorming/protocol.md` had 5 **OPEN**. Grilling landed on a pattern: almost
every OPEN resolves to "the schema must let this be declared, the protocol picks no
default" — cadence, hardware-token identity, algorithm choice, identity count. The
"cryptid protocol" naming collision flagged going in turned out moot: nothing here
actually was the operator's out-of-scope deployment policy.

# Tasks
- [x] Grill to resolve the OPENs and pressure-test scenarios
- [x] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
    ([[docs/adr/0005-no-protocol-level-defaults]],
    [[docs/adr/0006-algorithm-choice-is-policy-compatibility-is-protocol]],
    [[docs/adr/0007-multiple-identities-are-first-class]],
    [[docs/adr/0008-ssh-breakglass-for-independent-revocability]])
- [x] Update `CONTEXT.md` with resolved vocabulary: resident key, break-glass key
- [x] Write `docs/protocol.md`

> [!NOTE]
> Deferred forward: algorithm-compatibility validation + N-identity support →
> [[plan/01-grilling/04-artifact-model]]. No-default cadence field, hardware-token
> identity field, algorithm-choice parameters → [[plan/01-grilling/05-schema]].
> YubiKey-config plugin for token inventory metadata → [[plan/01-grilling/07-plugins]].
