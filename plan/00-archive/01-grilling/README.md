---
tags:
  - type/plan/segment
  - scope/design
blocked-by: []
---

Turn `docs/brainstorming/*.md` into durable design decisions, one file at a time, in
the order `docs/brainstorming/README.md` recommends. For each file: interview the
user until every **OPEN** is resolved and no hidden assumption survives, capture
resolved vocabulary in `CONTEXT.md`, write an ADR in `docs/adr/` for any decision
that's hard to reverse, non-obvious, and the result of a real trade-off, then write
the finalized doc to `docs/<name>.md`.

`docs/brainstorming/<name>.md` is left in place as a frozen historical record once
its task is done — not promoted or deleted. (May reconsider and delete the
brainstorming corpus later once all eight are finalized.)

Task order matches the reading order in `docs/brainstorming/README.md`, and each
task is `blocked-by` the one before it: later docs assume earlier ones are settled.

> [!NOTE]
> Follow-up once all eight are done: a top-level usage guide that advertises cryptid's
> strengths and weaknesses up front (recommended operating environment, what it does and
> doesn't defend against). Done: [[plan/00-archive/09-hardware-credentials/07-the-usage-guide]] wrote
> it as `docs/usage-guide.md`, once hardware landed and the guide had a real operating
> environment to describe.

# Associated Tasks

%% LANDMARK %%
