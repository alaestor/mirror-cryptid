---
tags:
  - type/plan/task
  - scope/core
status: todo
blocked-by:
  - "[[plan/13-deployment-projection/02-the-role-vocabulary-verb]]"
---

Build `cryptid path`, per
[ADR-0079](../../docs/adr/0079-cryptid-answers-a-path-query-and-does-not-export.md).

```
cryptid path <target> [--role ROLE] [--generation NAME] [--roles] [--generations] [--json]
```

It resolves the target through the **existing** verb-target grammar
([ADR-0042](../../docs/adr/0042-any-declared-artifact-is-a-verb-target.md)) -- no second
resolver -- picks the newest generation unless `--generation` names one, and joins the role's
filename from the owning plugin's vocabulary. Plain output is **one absolute path on stdout,
newline-terminated, and nothing else**; that line is a stability commitment, and everything
else grows additively under `--json`.

Refusals, all non-zero with empty stdout: the target is declared but never applied; the
named generation does not exist; the role is not in the target's vocabulary; the artifact is
`secret`-class and the vault is shut.

# Tasks
- [ ] `cli.py`: the subparser, next to `explain` but not part of it
- [ ] Resolution: reuse whatever `plan`/`proof` resolve targets with
- [ ] `--generations` lists generations newest-first, one per line; `--roles` lists the
      target's role names
- [ ] Decide `--role`'s default: refuse when a target offers more than one role, or let a
      plugin nominate a primary. Refusing is the safer starting point and can be relaxed
- [ ] `--json` carries the path, the generation name, the role, the class, and the type
- [ ] Unit tests over a real app home, including every refusal above
- [ ] `docs/usage-guide.md`: a worked export script -- open the vault, `cryptid path`, copy,
      close -- since that script is now the whole of export
