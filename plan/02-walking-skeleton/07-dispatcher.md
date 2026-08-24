---
tags:
  - type/plan/task
  - scope/core
status: todo
spec: []
blocked-by:
  - "[[plan/02-walking-skeleton/03-schema-core]]"
  - "[[plan/02-walking-skeleton/04-app-home-and-generations]]"
  - "[[plan/02-walking-skeleton/05-vault-interface-and-luks]]"
---

Cryptid's command surface and the machinery behind it. The dispatcher reads the frozen
manifest, resolves a target name to a plugin and its attributes, and execs that plugin's
verb with JSON on stdio
([ADR-0021](../../docs/adr/0021-plugin-wire-format-is-json-on-stdio.md)).

`plan`, `apply`, and `proof` accept **more than one explicit named target** in a single
call. That is cryptid's entire answer to what the legacy scripts called a batch operation.
Targets are exact declared names only — no property-based filter language, no glob, no
declared "workflow" concept. Anything resembling filtered bulk selection is an external
script's job: the schema is already Nix, so querying it and passing cryptid a name list is
trivial. See [plugins.md](../../docs/plugins.md#multi-target-invocation).

The interaction model is the differentiating feature and it is built here. Every plugin
*verb* declares its `requires:` — a manifest of totals, never a sequencing spec. Core
computes the union across the resolved target list, **fails before any mutation** if
something is missing, prompts once for everything, holds credentials for the session, and
discards them.

Secret material reaches a plugin over a **file descriptor**, never a filesystem path, not
even on tmpfs. A documented tmpfs fallback covers a tool that can't accept fd input. No
agent process — a long-lived thing holding secrets outlives the operation it was needed
for. Core's obligation ends at reliable delivery to the plugin process; what the plugin
does with the material from there is the plugin's business.

Prefer passing the descriptor through to the child. Reading a secret into a Python object
so it can be written back out is the shape to avoid.

A plugin verb call is atomic from core's point of view: it succeeds or it fails. Core
tracks no partial state within a call and there is no resumption. Re-running after a
failure naturally skips already-committed work, because generative artifacts commit
atomically and `plan` always recomputes from current state — that falls out of
[ADR-0011](../../docs/adr/0011-generative-operations-commit-atomically.md) rather than
needing recovery machinery.

> [!NOTE]
> Touch budgeting and the batched "touch 3 of 7" announcement are **not** built here.
> Nothing in this segment requires a touch, so the accounting would be untested by
> construction. Build the `requires:` union and the fail-before-mutation precheck now, in
> a shape that has somewhere obvious for touch ordering to land; the drumbeat itself
> arrives with the device plugin.

# Tasks
- [ ] CLI surface: `vault`, `plan`, `apply`, `verify`, `explain`, `selftest`
- [ ] Manifest reading and target-name resolution to plugin plus attributes
- [ ] Multi-target resolution accepting exact declared names only
- [ ] `requires:` union across resolved targets, computed per verb
- [ ] Fail-before-mutation precheck on the union
- [ ] Single passphrase prompt; session-held credentials discarded at the end
- [ ] Secret delivery over file descriptor, with the tmpfs fallback documented
- [ ] Plugin subprocess invocation over JSON on stdio
- [ ] `plan` output distinguishing routine derived work from consequential generative work
