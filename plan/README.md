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

## On specification

There is no `spec/` directory and tasks carry no `spec` field. `docs/` is this project's
specification -- `protocol.md` owns the credential inventory, `artifact-model.md` the
semantics, `schema.md` the syntax and every refusal, `state.md` the on-disk layout,
`plugins.md` the verb contracts. A second hand-written tier would split authority, and
prose drifting away from the thing it describes is the failure this whole redesign exists
to correct. ADR-0004 answers it the other way: documentation is *generated* from the
definitions it documents. The schema reference follows from the module options the same
way `RECOVERY.md` follows from the rules.

One specification is planned, and it is not a per-task or per-plugin artifact. The plugin
interface is a wire protocol between independently-versioned executables, and third-party
plugins may be written in any language -- so a plugin author has neither the operator
framing of `docs/` nor the ability to read cryptid's own Python. That contract needs
writing down.
It ships as a **conformance harness**: point it at any plugin executable, and passing is
what conformant means, with prose beside it for the reasoning. It gets written after the
third plugin, when `plugins.md`'s YAGNI warning says the shape is finally known -- writing
it sooner would invent the thing that warning tells us to discover.

## Grilling tasks

A segment that changes a contract, or that builds against an unfamiliar external
ecosystem, opens with a **grilling task**: settle the design first, write the ADR,
patch the `docs/` file that owns the subject, and only then write the implementation
tasks the grilling turns out to need. Those implementation tasks are therefore absent
when the segment is opened -- that is intended, not an oversight. The pattern is
established in [[plan/03-plugin-distribution/01-grilling-plugins-as-packages]].

Grilling is an interview, and the interviewer is allowed to be under-informed. Where a
question turns on the state of an external ecosystem rather than on cryptid's own
design -- what tools exist, what they can and cannot simulate, what a protocol actually
requires -- **ask the user to run a web-search agent and drop its transcript, as JSON,
into the git-ignored scratch folder.** The precedent is
`__git-ignored-legacy-files/YubiKey Mocking and Simulation Tools.json`. The point is a
broad survey to argue from, not an answer: the agent maps the option space and names the
tools, and grilling proceeds from that jumping-off point with the specifics verified
against the tree and the tools themselves. Asking is cheap; guessing at an ecosystem and
designing around the guess is not.

## Invariants

- Empty link lists are `[]`, not a bare `-`. A bare `-` parses as `[null]` and
  poisons every filter that touches it.
- `blocked-by` never contains the note itself, and the dependency graph is acyclic.
- `blocked-by` points only at segment or task notes.
- A segment is done when every task in it is `done` or `dropped`; it is blocked
  when any unfinished task is blocked. Neither is written down.
- Completed segments move to `00-archive/` intact. Task notes are not deleted;
  history is the point.

## Scopes

`scope/*` tags share one vocabulary with conventional-commit scopes, listed in
`AGENTS.md`, but not one spelling: frontmatter tags may nest into a path for Obsidian's
benefit (`scope/core/schema`), while commit scopes stay flat (`schema`). See AGENTS.md for
the rule connecting them. A tag whose segments contain no valid scope is a mistake in one
place or the other.

## The v0.1.0 milestone

v0.1.0 is a **working product**: the `pgp`, `age`, and `ssh` plugins, YubiKey support, a
vault backend, enough schema expressiveness to state an operator's real policy, and a way
to get artifacts out of the app home and into a deployment. Its acceptance criterion is not
a checklist -- it is
[[plan/14-v0-1-0-acceptance/02-live-fire-on-real-hardware]]: the operator's own protocol,
provisioned onto a real token, with nothing surprising them. Every segment below is a
prerequisite to that.

The protocol itself is written down, in the schema's own language, at
`tests/schema/milestone/protocol-v0.1.0.nix`. It does not evaluate yet, and that is the
point: each way it fails is a named gap. `tests/schema/default.nix` scans only `valid/` and
`refused/`, so it gates nothing until it graduates
([[plan/14-v0-1-0-acceptance/01-the-protocol-fixture-graduates]]).

Segments, in dependency order:

| Segment | What it owes v0.1.0 |
| --- | --- |
| [[plan/07-hardware-simulation]] | The two double gaps that block simulated coverage: a YubiKey-shaped ATR (`07`) and PIV GENERATE (`08`, ADR-0072) |
| [[plan/09-hardware-credentials]] | All three credential types landing, proving, and recovering; `card-present` (ADR-0069); `pgp`'s widened scope (ADR-0070); dispatchable `outputs`; the `settings` block (ADR-0073) |
| [[plan/12-sealing-host-material]] | Menu-published mechanisms (ADR-0078) and `age-encrypt` (ADR-0071) -- the first mechanism, and the only step that moves private material out of the vault |
| [[plan/13-deployment-projection]] | Artifacts projected into an operator-chosen layout. Opens with a grilling task; shape deliberately undecided |
| [[plan/10-documentation-reconciliation]] | The drift audit. A release whose docs describe a different program is not one |
| [[plan/11-vault-session-ergonomics]] | Closing a vault across invocations, and the honesty audit |
| [[plan/14-v0-1-0-acceptance]] | The gate itself |

Narrative order and dependency order disagree here on purpose: `10` and `11` are numbered
before the segments they follow, because `blocked-by` is the dependency graph and the
prefixes are only the order the work reads in.
