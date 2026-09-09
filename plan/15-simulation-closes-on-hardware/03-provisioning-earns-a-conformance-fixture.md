---
tags:
  - type/plan/task
  - scope/yubikey
status: todo
blocked-by: []
---

`tests/conformance/` holds a fixture per plugin capability -- `age`, `age-encrypt`,
`age-landing`, `pgp`, `pgp-landing`, `pgp-revoke`, `ssh`, `ssh-landing` -- and none for
the yubikey plugin at all. Device provisioning is the one capability on the milestone
whose only coverage is `tests/test_plugin_yubikey.py`, which mocks `ykman` and `oct`
outright.

The gap did not surface until `schema-simulated` was made to work, because nothing else
exercised the plugin against a card. A conformance fixture is the cheaper guard: it runs
under `conformance-simulated` on every change, not only when someone remembers to sweep
the schema corpus.

# Tasks
- [ ] `tests/conformance/yubikey.json`, covering `plan`/`apply`/`probe` on one applet
- [ ] The reset-from-stock path specifically -- ADR-0056's wipe is the irreversible step
      and the one an operator most needs announced correctly
