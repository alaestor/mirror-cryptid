---
tags:
  - type/plan/task
  - scope/yubikey
status: todo
blocked-by: []
---

# Run the protocol on the secondary token

The proposed scope, read-only inventory, destructive effects, and rehearsal blocker are
recorded in [the secondary run design](03-secondary-run-design.md). No live `apply` or
applet reset has been authorized yet.

Use serial `33205814` and an isolated, disposable app home. The production schema names
the primary token, serial `27413718`, and must not be run unchanged against live hardware.
Inventory the secondary token before designing any reset or slot replacement. Past sessions
may have left useful state on it.

> [!CAUTION]
> An applet reset destroys its credentials, and a landing can replace the key in a slot.
> Record the exact targets and effects, then obtain approval before running a destructive
> step. Disconnect the primary token during the run.

# Tasks

- [ ] Record the code revision, current secondary-token applet and slot state, and which
      operations the prior sessions actually exercised. Do not count an unrecorded run as
      acceptance evidence.
- [x] Derive a test schema that names only the secondary serial. The serial-only variant
      passed the full simulated ceremony in a disposable home and vault. The live home
      has not been created.
- [ ] Review the complete live `plan`, including every prompt, touch, reset, slot import,
      and key generation. Record expected behavior and obtain approval for exact destructive
      steps before `apply`.
- [ ] Run `apply` and record a sanitized transcript of each operation and its observed PIN
      and touch behavior. Keep PINs, passphrases, management keys, and private material out of
      the record.
- [ ] Run bare `proof` and `verify`, inspect the generated `RECOVERY.md`, and confirm public
      artifacts against the token. Record every failure or limitation rather than treating
      exit status alone as acceptance.
- [ ] Record the result with the schema, code revision, token serial, expected and observed
      behavior, and unresolved findings. If it passes, update the README hardware warning,
      operating guide, and this checklist to state the tested scope. Do not claim general
      production readiness from one passing token run.
