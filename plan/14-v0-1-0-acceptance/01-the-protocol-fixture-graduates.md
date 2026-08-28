---
tags:
  - type/plan/task
  - scope/schema
status: todo
---

`tests/schema/milestone/protocol-v0.1.0.nix` moves to `tests/schema/valid/`, unchanged, and
the corpus accepts it.

The fixture is the operator's protocol written in the schema's own language: an eternal
offline PGP certification primary; resident sign and encrypt subkeys with expiry, landed on
the token; a further signing subkey delivered to a host under age encryption; two age keys
and two ssh keys, each resident plus offline recovery; and the tested `recipients.txt` and
`authorized_keys` those pairs materialize into.

It does not evaluate today, and that is its job -- every failure is a named gap in
expressiveness. `tests/schema/default.nix` scans only `valid/` and `refused/`, so it gates
nothing until it graduates.

Known gaps at filing, each owned elsewhere:
- `settings.diagnostics.<name>` -- [[plan/09-hardware-credentials/12-the-settings-block-and-named-diagnostics]]
- `hardware` primaries and vault-resident subkeys -- [[plan/09-hardware-credentials/10-pgp-hardware-exposure-and-vault-subkeys]]
- a dispatchable `outputs` and a `rekey` mechanism -- [[plan/09-hardware-credentials/11-outputs-become-dispatchable]], [[plan/12-host-material-rekeying]]

# Tasks
- [ ] Walk the evaluation failures and file anything not already owned above
- [ ] Move the fixture into `valid/` once it evaluates, with its milestone commentary trimmed
      to what a fixture should carry
