---
tags:
  - type/plan/task
  - scope/design
status: done
spec: []
blocked-by:
  - "[[plan/01-grilling/04-artifact-model]]"
---

`docs/brainstorming/schema.md` — 6 **OPEN**, the most of any doc. The declaration
language and its UX. `principles.md` already overrides one call here: implicit
break-glass creation from `recovery = "breakglass"` is wrong; declare both, link
explicitly.

Carries three decisions from [[plan/01-grilling/03-protocol]]: rotation cadence is a
mandatory per-credential field with **no default**; a hardware-tier credential can
name the physical token it's bound to (e.g. serial) as inventory metadata; algorithm
choice (SSH key type, age post-quantum or not) is a per-credential/per-plugin
parameter, no protocol default.

Carries two decisions from [[plan/01-grilling/04-artifact-model]], both explicitly a
**wishlist** — schema UX/feasibility get final say over this shape, not the other way
round: (1) composition between related credentials (e.g. a resident key and its
break-glass pair) should be declared as explicit schema structure — nesting or an
equivalent field — never inferred from a naming convention; likely realized as native
nesting (e.g. Nix attrsets) rather than a separate "composed-of" field, per ADR-0009.
(2) no implicit break-glass/co-output creation — this was already `principles.md`'s call,
reaffirmed by ADR-0009: two related credentials are two separate declarations.

# Tasks
- [x] Grill to resolve the OPENs and pressure-test scenarios
- [x] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [x] Update `CONTEXT.md` with any resolved vocabulary
- [x] Write `docs/schema.md`

> [!NOTE]
> Identity turned out narrower than framed: not a general dimension, but a PGP-plugin-only
> hard relation (primary certifies subkeys); everything else's naming (`alice/`, `pc/`) is
> a soft relation with no enforced meaning. `expiry` similarly demoted to a PGP-plugin
> field; `rotationCadence` is the actual universal core field, per `03-protocol`.
> `device`/`host` stayed two attributes. `recovery` is an explicit credential-name link,
> not a keyword — the doc's own table had drifted from its RESOLVED note. Outputs are a
> separate top-level block; outputs may be inputs to other outputs. Schema language
> settled as Nix, and the schema itself is a module system — a small type-agnostic core
> plus per-plugin `options`/`config` ("schema-of-schemas") — see ADR-0012. Schema's
> physical home is the app home directory only; any external authoring source (a flake,
> dotfiles) is out of cryptid's scope — see ADR-0013. Both composition wishlist items
> carried from [[plan/01-grilling/04-artifact-model]] confirmed workable as-is.
>
> Forward notes planted for [[plan/01-grilling/06-state]] and
> [[plan/01-grilling/07-plugins]]: file-path/on-disk naming conventions overlap with
> schema and aren't yet separated; whether host-material export/rekeying is a cryptid
> subfeature or an external schema-consuming tool is undecided.
