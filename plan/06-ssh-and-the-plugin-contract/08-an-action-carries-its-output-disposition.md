---
tags:
  - type/plan/task
  - scope/core
status: todo
blocked-by:
  - "[[plan/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks]]"
---

[ADR-0051](../../docs/adr/0051-an-action-is-argv-plus-its-output-disposition.md): an action
in `plan`'s answer carries what happens to its output alongside its `commands`, and
`explain` renders it.

Small and self-contained. The test that matters is `plugin_ssh`'s `ssh-keygen -y` step:
today `plan` prints a command that, run literally, prints to a terminal and produces
nothing. Afterwards the printed sequence is runnable by a person, which is the property
`explain` exists for.

Core's rendering stays dumb — a declared disposition becomes a redirect in the printed text
and nothing else. Do not let core acquire an opinion about the command.

# Tasks
- [ ] The action shape grows an output disposition; core renders it in `explain`
- [ ] `plugin_ssh`'s `-y` step declares it; `pgp` and `age` audited for the same
- [ ] Tests: the printed sequence for a capturing action is executable as printed
