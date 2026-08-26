# A plugin proof-gates its own irreversible apply

[ADR-0011](0011-irreversible-operations-commit-atomically.md) requires that a generative
rule build into a temporary area and commit only after `proof` succeeds, and
[artifact-model.md](../artifact-model.md#known-gaps-and-a-future-rework-of-verify) recorded
that `apply` does not do this. The reason it does not is structural rather than an
oversight: the temporary area is `generations.stage()`, a context manager the *plugin*
drives inside its own `apply`, and core sees one atomic call that returns after both
commits. There is no moment during that call at which core holds a handle on staged state.

The gate therefore lives inside the plugin: `apply` proves what it built before committing,
reusing the same internal code its `proof` verb exposes, and reports in its answer that
proof ran. Core is not the enforcer. That cost is the whole reason this is written down —
a plugin that skips the gate is indistinguishable from one that does not, and the
conformance harness ([plan/README.md](../../plan/README.md), written after the third plugin)
is where it becomes checkable rather than merely required. A consequence for the interaction
budget: a plugin's `plan` must count proof's touches inside its own `requires:`, because
core can no longer schedule proof as a step of its own.

**Considered:** a two-phase wire protocol, where `apply` returns a staged handle, core
proves against it, and a `commit` or `discard` verb follows. Rejected — [plugins.md](../plugins.md#partial-failure)
commits to "a plugin verb call is atomic from cryptid core's point of view," and this
reverses that for the one operation where partial state is most dangerous, adding two verbs,
a resumption story, and a window in which the app home holds staged material nobody owns.
**Considered:** proving after the commit and deleting the generation on failure. Rejected —
it writes irreversible material to disk before it is known good, and a crash inside the
window leaves exactly the half-explained generation ADR-0011 exists to forbid.

Atomicity reaches one verb call and no further. When an invocation mints a credential and
then re-derives a group that consumes it
([ADR-0045](0045-apply-re-derives-the-downstream-closure.md)), a failure in the second step
leaves the first committed. That is correct: the minted material is real and cannot be
un-minted, the graph is create-once-then-verify, and re-running `plan` reports exactly the
one piece of work that remains. A transaction spanning several plugin calls would have to
roll back entropy, which is not an operation that exists.
