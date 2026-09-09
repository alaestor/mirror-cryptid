---
tags:
  - type/plan/task
  - scope/core
status: done
blocked-by:
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks]]"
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
- [x] The action shape grows an output disposition; core renders it in `explain`
- [x] `plugin_ssh`'s `-y` step declares it; `pgp` and `age` audited for the same
- [x] Tests: the printed sequence for a capturing action is executable as printed

## Notes

`manual.Command` grows an optional `capture: str | None` field: the path a plugin declares
its stdout would land at if run for real. `Command.parse` reads it off the wire,
`Step.emit` puts it back on, and `Command.render()` is the one place that turns it into
text — `shlex.join(argv)` followed by `> {shlex.quote(capture)}` when `capture` is set,
nothing otherwise. `explain` needed no change at all: it already calls `command.render()`
and that function is now dumber only in the sense that it knows one more thing, not in the
sense that `explain` had to learn anything about `ssh-keygen`.

`plugin_ssh.mint.mint_commands`'s derive step (`ssh-keygen -y`) is the one command in the
whole codebase that needed this — it declares `capture` at the public key's prospective
path, and its summary dropped the "written as ..." prose now that the path is structural.
`age-keygen -y -o <path>` and `sq key delete --output=<path>` both already have an explicit
`-o`/`--output` flag, so `pgp` and `age` were audited and need nothing: their commands
already write to a real path, and nothing there prints to stdout for `plan` to have gotten
away with quietly.

Tests: `Plan.test_the_derive_step_declares_a_capture` pins the field's presence and target;
`Plan.test_the_printed_sequence_is_executable_as_printed` runs every command in `plan`'s
own answer through a real shell, in order, exactly as `explain` would print them, and
checks the result against what `apply` produces — which is the property ADR-0051 exists
for. Full suite: 347 tests, `OK (skipped=57)` with `sq` on `$PATH`.
