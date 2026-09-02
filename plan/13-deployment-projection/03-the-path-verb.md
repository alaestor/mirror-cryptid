---
tags:
  - type/plan/task
  - scope/core
status: todo
blocked-by:
  - "[[plan/13-deployment-projection/02-pgps-revocation-recipe]]"
---

Build `cryptid path`, per
[ADR-0079](../../docs/adr/0079-cryptid-answers-a-path-query-and-does-not-export.md) and
[ADR-0080](../../docs/adr/0080-revocation-is-a-recipe-published-artifact-not-a-role.md).

```
cryptid path <target> [--generation NAME] [--generations] [--json]
```

It resolves the target through the **existing** verb-target grammar
([ADR-0042](../../docs/adr/0042-any-declared-artifact-is-a-verb-target.md)) -- no second
resolver -- picks the newest generation unless `--generation` names one, and joins the
target's one file onto it: every declared artifact (credential, group, or output) resolves
to exactly one file per generation once task 02 lands, so there is nothing left to
disambiguate. Plain output is **one absolute path on stdout, newline-terminated, and
nothing else**; that line is a stability commitment, and everything else grows additively
under `--json`.

Refusals, all non-zero with empty stdout: the target is declared but never applied; the
named generation does not exist; the artifact is `secret`-class and the vault is shut.

# Tasks
- [ ] `cli.py`: the subparser, next to `explain` but not part of it
- [ ] Resolution: reuse whatever `plan`/`proof` resolve targets with
- [ ] `--generations` lists generations newest-first, one per line
- [ ] `--json` carries the path, the generation name, the class, and the type
- [ ] Unit tests over a real app home, including every refusal above
- [ ] `docs/usage-guide.md`: a worked export script -- open the vault, `cryptid path`, copy,
      close -- since that script is now the whole of export
