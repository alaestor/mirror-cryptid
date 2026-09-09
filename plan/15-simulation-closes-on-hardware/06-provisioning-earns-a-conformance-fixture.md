---
tags:
  - type/plan/task
  - scope/yubikey
status: todo
blocked-by: []
---

`tests/conformance/` holds a fixture per plugin capability -- `age`, `age-encrypt`,
`age-landing`, `pgp`, `pgp-landing`, `pgp-revoke`, `ssh`, `ssh-landing` -- and none for the
yubikey plugin. Device provisioning is the only capability on the milestone whose entire
test coverage mocks its tools: `tests/test_plugin_yubikey.py` patches `ykman` and `oct`
outright and never reaches a card.

It is also the capability that performs the irreversible step. ADR-0056's reset is a wipe,
and the operator's protection against a surprise there is that the plan announced it
correctly beforehand -- a claim currently backed by mocks.

The gap did not surface until `schema-simulated` was made to work, because nothing else
exercised this plugin against a card. A conformance fixture is the cheaper guard: it runs
under `conformance-simulated` on every change rather than when somebody remembers to sweep
the schema corpus.

# Tasks
- [ ] `tests/conformance/yubikey.json`, covering `plan`/`apply`/`probe` on one applet
- [ ] The reset-from-stock path specifically, including that the plan announces the wipe
- [ ] The rotation path, since `plan` distinguishes a rotation from a reset by reading the
      vault and that distinction has only ever been tested against a mock
