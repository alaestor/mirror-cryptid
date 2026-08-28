---
tags:
  - type/plan/task
  - scope/yubikey
status: todo
blocked-by:
  - "[[plan/14-v0-1-0-acceptance/01-the-protocol-fixture-graduates]]"
---

Provision the operator's real YubiKey with the graduated protocol, end to end, and record
what happened.

This is the only item on the milestone whose acceptance criterion is a person rather than a
check, and it is deliberately last: every simulated path in segments 07 through 13 exists to
make this run boring. Where it is not boring, the surprise is the finding.

> [!CAUTION]
> Irreversible on real hardware. Provisioning is a wipe (ADR-0056), and a landing destroys
> whatever occupied the slot. Run `plan` and read it in full before `apply`, and take the
> vault backup first.

# Tasks
- [ ] `plan` the whole protocol and read it end to end -- every prompt, every touch, every
      destructive step announced before anything runs
- [ ] `apply`, with the interaction budget actually observed against what was announced
- [ ] `proof` and `verify` clean afterwards, and `probe` honest about what it cannot see
- [ ] `recover` rendered and read as if cryptid were gone -- ADR-0017's invariant, tested by
      reading rather than asserted
- [ ] Record surprises as findings against the segments that own them; a surprise here is a
      defect there
