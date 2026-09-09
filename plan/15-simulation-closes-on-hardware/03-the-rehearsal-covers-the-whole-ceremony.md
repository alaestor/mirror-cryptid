---
tags:
  - type/plan/task
  - scope/nix
status: done
blocked-by:
  - "[[plan/15-simulation-closes-on-hardware/01-cryptid-refuses-rather-than-hangs]]"
  - "[[plan/15-simulation-closes-on-hardware/02-the-read-only-verbs-reach-a-whole-protocol]]"
---

`schema-simulated` stops when `apply` returns. Extend it through the rest of the live-fire
checklist, so that the ceremony has been performed before it is performed for real.

Order matters and is the same order the operator will use: `plan` read in full, `apply`,
then `proof` and `verify`, then `probe`, then `RECOVERY.md` read as if cryptid were gone.

Two things already known about the last of those: it renders (449 lines against the
protocol fixture), and `vault adopt` prints a `RECOVERY.md was not regenerated` warning at
the start of every run, because the card has nothing to report yet. That warning is
harmless and reads exactly like a failure, which is the opposite of what a rehearsal should
teach an operator to ignore.

> [!CAUTION]
> Blocked on 01 in a way worth stating: `proof` prompts, and a rehearsal that hangs behind
> a prompt is how the eight-minute stall in 01 was found in the first place. Do not extend
> the harness past `apply` until a non-interactive cryptid refuses instead of waiting.

# Tasks
- [x] `proof` and `verify` run after `apply`, with their exit status carried out
- [x] `probe` too, once 02 has settled what it is
- [x] `RECOVERY.md` rendered and its length asserted, so "it regenerated" is a fact rather
      than an assumption
- [x] Quieten the `vault adopt` warning, or explain it in the output where it appears
- [ ] Keep the whole run inside the 46 seconds `apply` costs today, near enough that nobody
      is tempted to skip it

# What the rehearsal found

Extending past `apply` turned up three defects, every one of which would have surfaced for
the first time on real hardware:

- A landing already landed planned `requires: []`, so a standalone `cryptid proof` refused
  itself for want of the User PIN it had just declined to ask for (pgp).
- A hardware-exposure credential answered `failed` to `proof` and PROBLEM to `verify`,
  because neither looked for its material where it actually lives. Its landing holds both
  halves (`artifact.py` already knew this) and is checked in its own right (age, ssh,
  core).
- A device secret's `proof` answered `failed` for "no non-destructive PIN check exists".
  Nothing was tried, so nothing failed; the neighbouring materialization branch in the
  same function already answers `not-applicable` for a target it equally owns. The test
  pinning the old answer cited ADR-0043, which no longer exists (yubikey).

With those fixed the whole ceremony is clean end to end.

# Costs 72 seconds, not 46

The checklist asked for the whole run to fit inside the 46 seconds `apply` cost alone.
`plan`, `proof` and `verify` add about 26 seconds between them and none of it is waste --
`proof` re-authenticates to both applets. Not worth contorting the rehearsal to hit a
number; if it ever needs to shrink, the honest lever is running the phases concurrently,
not dropping one.

# Nothing to quieten

`vault adopt` no longer warns about `RECOVERY.md`. Its stderr is deliberately left
unredirected, so if it starts warning again the rehearsal says so.
