---
tags:
  - type/plan/task
  - scope/core
status: done
blocked-by: []
---

`plan` may overstate the work it would do and must never understate it, and it may never
overstate destruction. The rule is written
([docs/plugins.md](../../docs/plugins.md#what-plan-may-say-and-in-which-direction-it-may-be-wrong),
[ADR-0062](../../docs/adr/0062-a-plugin-reports-destructiveness-rather-than-core-inferring-it.md))
and `plugin_yubikey` was built against it. The other three predate it and were checked by
eye, which is how the misreading this rule came from survived four plugins in the first
place.

The related correction is already in: a `describe` ceiling is a *bound*, not a precondition
(ADR-0049), so `plan` being called with the vault shut is core calling it correctly rather
than a contract violation. That reading is what makes the audit's question "does it
overstate in the safe direction" rather than "should it have been called at all".

# Tasks
- [x] Walk `pgp`, `age`, and `ssh`'s `plan` for every target kind, with the vault shut and
      open, and confirm each errs upward on work and never announces destruction it cannot
      confirm
- [x] Same walk for `probe` and `proof`, which have the same shut-vault exposure and no
      rule stated for them yet — decide whether the rule generalises or stops at `plan`
- [x] Add the shut-vault case to whatever the conformance harness ends up asserting
      ([[plan/00-archive/06-ssh-and-the-plugin-contract]]), since it is a fixture state rather than a
      hardware one and costs nothing to cover

# Findings

All three (`pgp`, `age`, `ssh`) already conform, credential and group targets alike. Every
`plan` with the vault shut takes the generative branch unconditionally rather than reading
what is on file (it cannot), which is the required overstatement; the vault-open branch
checks `generations.current` and reports no work if the credential already exists, which is
the required floor. None of the three ever sets `destructive` — nothing they do is, group
materialization included — so there is no direction for a shut vault to get that one wrong
in. `plugin_yubikey` is the one plugin with a real destructive case, already audited when
the rule was written, and unchanged here. No code changed; this task was verification.

**The rule does not generalise to `probe` and `proof` in the same shape, and stops at
`plan`.** Reasoning, now written into docs/plugins.md beside the rule itself:

- `probe` and `proof` never announce an action core will run, so there is nothing for
  either to overstate or understate in the sense `plan`'s rule means. `probe` does carry a
  narrower analogue — `exists` is a tri-state (`verify.declared_exists`), and every plugin
  already reports `null` rather than a guessed `false` for a target with no public half
  and a shut vault. That discipline already existed in every plugin and in core; it was
  undocumented as a stated cross-plugin rule rather than unimplemented, so this task adds
  the missing sentence rather than a fix.
- `proof` needs no rule of its own because it is structurally never called with the vault
  shut: `apply` runs it inline after minting (vault already open by then), and `cryptid
  proof` computes its budget from `plan` first, which — by the rule just confirmed — always
  declares `vault-unlocked` for any target `proof` would otherwise be asked about closed.
  A plugin's own `proof` seeing a shut vault would be a bug in that invariant, not a case
  its `proof` needs to defend against.

**The conformance harness** (`plan/06-ssh-and-the-plugin-contract/10`) does not exist yet —
still `todo`, unblocked. The shut-vault fixture case for `plan` and `probe` is recorded as
a task item there for whoever builds it, rather than built here against a harness that
does not exist.
