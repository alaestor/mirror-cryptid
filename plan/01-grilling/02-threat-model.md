---
tags:
  - type/plan/task
  - scope/design
status: done
spec: []
blocked-by:
  - "[[plan/01-grilling/01-principles]]"
---

`docs/brainstorming/threat-model.md` had 1 **OPEN**, deferred as written to
[[plan/01-grilling/03-protocol]]. Grilling caught legacy conflation: "the USB device"
and "persistent partition" mixed the app's concerns with a separate, out-of-scope
"cryptid protocol"/"cryptid host" (an operator's personal deployment policy and a
downstream live-USB project — see `CONTEXT.md`). Reworded to storage-agnostic
"app home directory" throughout, which also required patching
[[plan/01-grilling/01-principles]]'s output (`docs/principles.md`, ADR-0001, ADR-0004).
Also dropped the "the live ISO is trusted" RISK — that's a `cryptid host` concern, not
this app's.

# Tasks
- [x] Grill to resolve the OPEN and pressure-test scenarios
- [x] Recorded the `RECOVERY.md` staleness-from-hand-edits RISK deferred from
    [[plan/01-grilling/01-principles]]
- [x] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions — none new;
    this task corrected terminology in ADR-0001/0004 rather than adding decisions
- [x] Update `CONTEXT.md` with resolved vocabulary: app home directory, vault, host,
    confidentiality class, exposure tier
- [x] Write `docs/threat-model.md`

> [!NOTE]
> Deferred forward: **OPEN: token loss without revocation** →
> [[plan/01-grilling/03-protocol]]. Vault backend pluggability →
> [[plan/01-grilling/06-state]] and [[plan/01-grilling/07-plugins]].
