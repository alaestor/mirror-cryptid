---
tags:
  - type/plan/task
  - scope/core
  - scope/age
status: done
blocked-by:
  - "[[plan/05-age-and-joint-operations/04-the-age-plugin]]"
---

The first derived artifact in the tree, and the dependency graph's first real exercise.

`recipients.txt` is the merge of a group's members' recipients, landing at
`public/age/<group-name>/<generation>/recipients.txt`
([ADR-0023](../../docs/adr/0023-artifact-paths-are-derived-not-declared.md), corrected in
place; the group declares the filename and nothing else).

## The three decisions this builds

**The cascade.** `plan` walks declared edges downstream of every named target and includes
any step whose inputs can all be read again; `apply` does what `plan` printed
([ADR-0045](../../docs/adr/0045-apply-re-derives-the-downstream-closure.md)). Nothing
generative ever enters the closure, which is the whole reason it is safe to do without
asking. Print the extra names before anything runs.

**Idempotence.** A rebuild producing identical bytes commits no generation and reports that
it is already current. Without this, rotating one member of a five-member group churns
generations holding the same content, against `state.md`'s rule that a generation exists
only alongside a real production event.

**The policy gate.** `policy.mutually-encryptable = true` makes the group's `apply` commit
only if a `proof` against the materialization passes
([ADR-0046](../../docs/adr/0046-mutually-encryptable-gates-a-groups-apply-on-a-proof.md)).
For age this asks the tool rather than re-implementing its rules: stanza labels already
forbid a post-quantum recipient from sharing a file with a conventional one, and the client
refuses. The eval-time equality assertion stays as the cheap pre-refusal.

> [!NOTE]
> The merge consumes each member's **current** generation only. The retired mark does not
> exist ([state.md](../../docs/state.md#open-questions)), and reading its absence as
> "nothing is retired" would make the file grow forever and keep rotated-out material a
> valid recipient. Narrower than
> [artifact-model.md](../../docs/artifact-model.md#generations) promises, deliberately, and
> wrong in the safe direction.

# Tasks
- [x] The age plugin's `apply` for a group target: merge the members' current recipients,
      stage, gate on proof where the policy asks, commit
- [x] Idempotent re-derivation: identical bytes commit nothing and report "already current"
- [x] The age plugin's `proof` for a group target: encrypt random bytes to the merged file,
      decrypt with each member's identity
- [x] The age plugin's `schema` module contributes the `mutually-encryptable` algorithm
      assertion, mirroring `pgp`'s
- [x] The downstream closure in `plan`, printed, and `apply` acting on it
- [x] Deferred: consume every non-retired generation rather than only the current one —
      blocked, needs the retired mark, which belongs to whichever segment designs rotation
      and does not exist yet. Revisit when it does.
- [x] Tests: membership change makes the file stale; the cascade re-derives it; a
      re-derivation with no change commits nothing; an incompatible pair fails the gate and
      leaves the previous generation in place
