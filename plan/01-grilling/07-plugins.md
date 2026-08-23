---
tags:
  - type/plan/task
  - scope/design
status: todo
spec: []
blocked-by:
  - "[[plan/01-grilling/06-state]]"
---

`docs/brainstorming/plugins.md` — 2 **OPEN**. Plugin kinds, contract, interaction
requirements.

Carries a decision from [[plan/01-grilling/02-threat-model]]: vault `init`/`open`/
`close` should be modeled as a plugin contract, the same as any other credential-type
plugin, rather than hardcoded to one backend. See
[[plan/01-grilling/06-state]] for the backend interface (now `init`/`open`/`close`/
`status`/`rekey`) this plugs into.

Carries three decisions from [[plan/01-grilling/06-state]]: (1) `vault.provider`'s
concrete shape (string/enum vs. a Nix package) is undecided, design it here; (2) a
candidate `extension.<name>` schema escape-hatch namespace, for consumer-owned data
(export destinations, etc.) that core cryptid validates the presence of but doesn't
interpret, sketched as `extension.export = [{ artifact = "name"; path = "/dest"; }]` —
concrete shape TBD, deliberately not retrofitted into the already-crystallized
`schema.md`; (3) whether host-material export/rekeying is a cryptid plugin or an
external tool remains genuinely open, carried again from `05-schema` via `06-state`.

Carries a decision from [[plan/01-grilling/03-protocol]]: a YubiKey-config plugin
(or similar) should be able to expose a physical token's name/serial/purpose as
inventory metadata, so hardware-tier credentials can name which token they're bound
to. Mechanism undecided.

Carries a decision from [[plan/01-grilling/04-artifact-model]]: `proof` is a new,
optional plugin capability alongside `probe` — a functional round-trip check (not a
structural one) confirming a credential actually works, gated by a hardware touch where
applicable, purely ephemeral (no recorded outcome). Design its contract here: what a
plugin implementing `proof` returns, how it composes across a declared composition (e.g.
proving `my-host` proves its declared children, then whatever merges consume them), and
confirm the touch-budget accounting in `plan --print-commands`/`explain` includes proof's
touches when a generative operation bakes proof in as its atomic-commit gate. See
ADR-0010, ADR-0011.

# Tasks
- [ ] Grill to resolve the OPENs and pressure-test scenarios
- [ ] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [ ] Update `CONTEXT.md` with any resolved vocabulary
- [ ] Write `docs/plugins.md`
