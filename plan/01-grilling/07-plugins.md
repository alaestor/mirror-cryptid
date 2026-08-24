---
tags:
  - type/plan/task
  - scope/design
status: done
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
- [x] Grill to resolve the OPENs and pressure-test scenarios
- [x] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [x] Update `CONTEXT.md` with any resolved vocabulary
- [x] Write `docs/plugins.md`

> [!NOTE]
> Both OPENs resolved: PIN session handling is fd-passing (primary) with a documented
> tmpfs fallback, no agent process; partial-touch failure needs no recovery machinery —
> a plugin verb call is atomic (succeed/fail, no mid-call resume), and re-running after
> a failure naturally skips already-committed work via the existing atomic-commit
> invariant. All four carried-forward items from 02/03/04/05/06 resolved too: backend is
> a fourth category distinct from the three plugin kinds (mechanism/credential/device),
> not folded into device; `vault.provider` is a string enum whose valid values are
> derived from build-time backend-module composition, not hardcoded
> ([ADR-0016](../../docs/adr/0016-vault-provider-enum-derived-from-build-composition.md));
> YubiKey inventory is a device-plugin-owned record referenced by name, not repeated per
> credential; `proof`'s contract is single-artifact only, with core walking the
> composition graph; host-material export/rekeying resolved as a mechanism plugin
> (closes a question carried since `05-schema`) — the deciding factor was that it needs
> opened-vault `secret`-class material, which nothing outside cryptid should touch.
> `extension.<name>` stayed deliberately undesigned, parked in
> [unplanned-feature-ideas.md](../../docs/unplanned-feature-ideas.md).
>
> The session went beyond the draft in one significant way: the brainstorming doc's
> "porcelain" layer (declared named workflows with property-based selectors, e.g.
> `rotate: all credentials where type == age and exposure != offline`) was rejected
> entirely, not just given concrete syntax. `plan`/`apply`/`proof` accepting multiple
> explicit named targets in one invocation covers the batching UX the legacy scripts
> needed; property-based bulk selection is pushed to external scripts querying the
> already-Nix schema directly, same posture as `export`. This **contradicts**
> `docs/brainstorming/tooling.md`'s legacy-migration table, which maps
> `scripts/workflows/*` to "declared workflows with property selectors" — flagged below
> for `08-tooling`.
>
> Forward notes planted for [[plan/01-grilling/08-tooling]]: (1) the legacy-migration
> table's `scripts/workflows/*` row needs updating — no declared-workflow feature exists
> to migrate into, only multi-target `plan`/`apply`/`proof` invocations plus (if actually
> needed) an external script; (2) `tooling.md`'s brainstorming draft states the plugin
> interface as settled "JSON in, JSON out" — `plugins.md` narrowed this to a constraint
> only (language-agnostic, subprocess-based), leaving exact serialization for discovery
> during implementation; reconcile the wording rather than re-committing to JSON
> specifically without re-deriving why.
