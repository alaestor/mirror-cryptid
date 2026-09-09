---
tags:
  - type/plan/task
  - scope/core
status: done
blocked-by:
  - "[[plan/00-archive/13-the-path-query/02-pgps-revocation-recipe]]"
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
- [x] `cli.py`: the subparser, next to `explain` but not part of it
- [x] Resolution: reuse whatever `plan`/`proof` resolve targets with
- [x] `--generations` lists generations newest-first, one per line
- [x] `--json` carries the path, the generation name, the class, and the type
- [x] Unit tests over a real app home, including every refusal above
- [x] `docs/usage-guide.md`: a worked export script -- open the vault, `cryptid path`, copy,
      close -- since that script is now the whole of export

# What landed

`src/cryptid/path.py` resolves a target's declared `class` (`credentials`, `groups`/
`materializations`, and `outputs` all carry one) to pick the one box, then joins the
newest -- or a named -- generation's one file onto it. No new resolver: `Manifest.resolve`
is the same one `plan`/`proof` already use.

One case the checklist's "every declared artifact... resolves to exactly one file" did not
name: a **landing** has no `class` of its own by design
(`modules/lib/_schema/eval.nix`'s own comment on `landings`, "`class` is a question for the
side being written, not for the target as a whole") -- a landed credential's plugin writes
a stub on one side and a public record on the other, both under the landing's name. `path`
refuses a landing target outright rather than guessing which side was meant; nothing in
ADR-0079/ADR-0080 says otherwise, and extending `path` to a landing's two sides is future
work if an operator's script ever needs it.
