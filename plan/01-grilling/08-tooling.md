---
tags:
  - type/plan/task
  - scope/design
status: done
blocked-by:
  - "[[plan/01-grilling/07-plugins]]"
---

`docs/brainstorming/tooling.md` — zero **OPEN** markers. Tool selection, pinning,
Nix's role, recovery without Nix. Same treatment as `principles.md`: grill briefly
for hidden assumptions even though nothing is flagged.

Carries two corrections from [[plan/01-grilling/07-plugins]]:

1. The legacy-migration table maps `scripts/workflows/*` to "declared workflows with
   property selectors." That feature doesn't exist anymore — `07-plugins` rejected
   schema-declared workflows and property-based filtering in core entirely. The
   migration story for those scripts is multi-target `plan`/`apply`/`proof` invocations,
   plus an external script querying the schema directly for anything genuinely
   property-based. Update the table row when writing `docs/tooling.md`.
2. The draft states the plugin interface as settled "JSON in, JSON out." `plugins.md`
   narrowed this to a constraint only — language-agnostic, subprocess-based — leaving
   exact serialization to discover during implementation. Reconcile the wording rather
   than re-asserting JSON specifically without re-deriving why it's needed now.

# Tasks
- [x] Grill for hidden assumptions and edge cases
- [x] Extract ADRs for hard-to-reverse, non-obvious, trade-off decisions
- [x] Update `CONTEXT.md` with any resolved vocabulary
- [x] Write `docs/tooling.md`

> [!NOTE]
> Both carried-forward corrections applied: the legacy-migration table now points
> `scripts/workflows/*` at multi-target `plan`/`apply`/`proof` invocations plus an
> external schema-querying script for anything property-based; the plugin-interface
> wording now matches `plugins.md`'s "language-agnostic, subprocess-based" constraint
> instead of re-asserting JSON.
>
> No OPENs to resolve, as expected, but the session surfaced two real scoping
> corrections and one genuine gap beyond the draft:
>
> 1. **App/host boundary, sharpened.** The brainstorming draft implied cryptid itself
>    guarantees recovery without Nix. Corrected: cryptid only guarantees its
>    dependencies as explicit Nix inputs and requires no Nix evaluation to *run*; the
>    invariant binds `RECOVERY.md`'s instructions (plain shell, tool names, no
>    cryptid-specific machinery), not toolchain availability, which is the
>    cryptid-host's deployment policy. See
>    [ADR-0017](../../docs/adr/0017-recovery-invariant-binds-instructions-not-toolchain-availability.md).
> 2. **`selftest` is a new, third checking operation**, distinct from `verify`
>    (structural, real artifacts) and `proof` (functional, real credentials):
>    `selftest` exercises the pinned tool surface against throwaway synthetic
>    material, gates any generative `apply`, reports pass/fail/unreachable per check
>    reusing `verify`'s vocabulary, and is exposed as a Nix flake check so `nix flake
>    check` is the CI/pin-review integration point. See
>    [ADR-0018](../../docs/adr/0018-selftest-gates-generative-apply-and-is-a-flake-check.md).
> 3. **A real gap surfaced outside this doc's surface**: YubiKey PIN/PUK/management-key
>    material doesn't fit any existing artifact vocabulary (not a `Credential`, not
>    schema-declared). Resolved as a new **Device secret** concept — vault-resident,
>    generative, owned by the device plugin, delivered via `requires:` resolution
>    instead of repeated operator prompts. This is `plugins.md`/`state.md`/
>    `CONTEXT.md` territory, not `tooling.md`'s; rather than leaving it as a
>    carry-forward note for a future session, it was folded directly into those
>    already-crystallized docs in a follow-up commit (`docs: extend plugins/state with
>    device secrets`) plus
>    [ADR-0019](../../docs/adr/0019-device-secrets-are-vault-resident-generative-artifacts.md),
>    since the resolution was already coherent enough not to defer.
>
> This closes `01-grilling` — all eight docs in `docs/brainstorming/README.md`'s
> reading order are now crystallized. Next phase is a synthesis pass reconciling
> everything into one coherent implementation plan.

> [!NOTE]
> Superseded in part by the synthesis pass. Correction 2 above reconciled `tooling.md`
> toward "serialization left to discover"; that deferral has since been resolved in favour
> of JSON on stdio —
> [ADR-0021](../../docs/adr/0021-plugin-wire-format-is-json-on-stdio.md). The reasoning:
> the YAGNI warning was right about the message *shapes*, which three plugins will teach
> us, and over-cautious about the *encoding*, which nothing further will. Left standing
> here as the record of what this session actually decided.
