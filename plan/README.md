# Planning

Long-term work is organised as **segments**: a folder holding one coherent piece
of work, split into **tasks**. Segments are the unit of intent ("what are we
building and why"); tasks are the unit of execution.

This file is the schema those notes follow. It exists so that both a human in
Obsidian and an agent reading raw markdown can rely on the same structure.

Example template can be found the [[.obsidian/userfiles/templates/00 segment/]] folder

## Layout

```text
plan/
├── README.md              this schema
├── 00-archive/            completed or abandoned segments, moved wholesale
└── 01-some-segment/
    ├── README.md          the segment note (folder note)
    ├── 01-some-backend.md task
    └── 02-some-frontend.md task
```

Numeric prefixes are **narrative order** -- the order the work reads in. They
are not dependency order; `blocked-by` is. Where the two disagree, `blocked-by`
wins, and the prefixes should probably be renumbered.

A segment folder contains a `README.md` and nothing but task notes.

## Segment note

```yaml
---
tags:
  - type/plan/segment
  - scope/nix          # zero or more; see AGENTS.md for valid scopes
blocked-by: []         # links to segments or tasks
---
```

Body: a high-level overview of the feature -- what it is, why it exists, what
"done" looks like, and the decisions already made that the tasks should not
relitigate. Then an `# Associated Tasks` heading holding the Waypoint landmark
flag, which generates the index of the folder's task notes.

## Task note

```yaml
---
tags:
  - type/plan/task
  - scope/nix
status: todo           # todo | doing | done | dropped
spec:                  # links into spec/; zero or more
  - "[[spec/rendering.spec]]"
blocked-by: []         # links to tasks or segments
---
```

Body: any context the checklist cannot carry -- design constraints, decisions
already made, warnings. Callouts (`> [!NOTE]`, `> [!CAUTION]`) for things that
must not be missed. Then a `# Tasks` heading with the checklist.

The checklist is the working state; nothing in the frontmatter duplicates it.

## Fields

| field       | type                | on           | notes                                    |
| ----------- | ------------------- | ------------ | ---------------------------------------- |
| `tags`      | list                | both         | exactly one `type/plan/*`, plus `scope/*` |
| `status`    | enum                | task         | `todo`, `doing`, `done`, `dropped`       |
| `spec`      | list of links       | task         | the contracts this task realises         |
| `blocked-by`| list of links       | both         | hard dependencies only                   |

The rule generally: a field is authored only if it cannot be derived. Derived
values belong in the Base view, not in frontmatter.

## Deferred checklist items

A checklist item left unchecked because the work it needs belongs to a task
that doesn't exist yet (rather than one that's merely `todo`) must link
forward to that task in its own line, with a short reason.

Obsidian would surface that link as a backlink on the target task
automatically, but an agent reading raw markdown has no such visibility --
grepping for inbound links is not something either of us should have to
remember to do. So the target task carries the reverse pointer too: a
`> [!NOTE]` callout in its body, placed after the `# Tasks` checklist, naming
the deferred item and linking back to the task that deferred it. Write it
when you defer, not later -- add the forward link and the backlink in the
same change.

```markdown
# Tasks
- [ ] Some item -- blocked: needs `Thing.svelte`, which doesn't exist yet
      ([[plan/04-later-segment/02-the-task]]). Revisit once that lands.
```

and, in the target task:

```markdown
> [!NOTE]
> Unblocks a deferred item in [[plan/02-earlier-segment/01-the-task]]: "Some
> item". Check it off there once this task covers the same ground.
```

This is distinct from `blocked-by`, which is whole-task and hard; a deferred
checklist item is often the only unfinished thing in an otherwise `done` or
`doing` task.

## Invariants

- Empty link lists are `[]`, not a bare `-`. A bare `-` parses as `[null]` and
  poisons every filter that touches it.
- `blocked-by` never contains the note itself, and the dependency graph is acyclic.
- `blocked-by` points only at segment or task notes.
- A segment is done when every task in it is `done` or `dropped`; it is blocked
  when any unfinished task is blocked. Neither is written down.
- Task `spec` links point at files that exist. A task with no spec link is
  either not yet specified or not spec-bearing (chores, build work); that is
  allowed, but for feature work it is a smell -- `spec/README.md` puts the
  specification first.
- Completed segments move to `00-archive/` intact. Task notes are not deleted;
  history is the point.

## Scopes

`scope/*` tags share their vocabulary with conventional-commit scopes, listed in
`AGENTS.md`. A tag that is not a valid scope is a mistake in one place or the
other.
