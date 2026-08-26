# `apply` re-derives the downstream closure of re-readable outputs

[artifact-model.md](../artifact-model.md) promises that `apply` "regenerates every derived
artifact downstream" and that rotation windows need "no manual bookkeeping", while
[plugins.md](../plugins.md#multi-target-invocation) says targets are "exact declared names
only". Rotating a group member makes its `recipients.txt` stale the instant the call
returns, so one of the two has to give.

`plan` computes the downstream closure of the named targets and prints the extra names it
found; `apply` does what `plan` printed. The closure is restricted to outputs whose inputs
can all be read again, and that restriction is what makes this safe rather than surprising:
a cascaded step can never mint, never consume entropy, never spend a touch, and never
prompt. Everything the operator would want to be asked about is excluded by construction,
and anything generative downstream stays out of the plan and surfaces as a `verify` finding
instead, because producing it is a decision the operator makes
([ADR-0034](0034-artifacts-are-outputs-with-declared-inputs.md)).

This does not reopen "exact declared names only", which was written to refuse a *query*
language — property filters, globs, declared workflows, anything where the operator names a
predicate and cryptid decides what matches. A closure over declared edges is not a query:
the edges are written down, the walk is deterministic, the result is printed before anything
runs, and no name enters it that the schema did not already connect to one the operator
typed.

**Considered:** requiring the operator to name the group. Rejected — it reinstates by hand
the bookkeeping the dependency graph exists to delete, and gets it wrong in the direction of
silent staleness, since forgetting is invisible until something fails to decrypt.
**Considered:** cascading behind a flag. Rejected — a flag makes the correct behavior opt-in
and the incorrect one the default, and there is no case where an operator wants a stale
`recipients.txt` badly enough to ask for it.

Re-derivation is idempotent. A step whose output would be byte-identical to the current
generation commits nothing and reports that it is already current, because
[state.md](../state.md#every-artifact-is-a-versioned-plugin-owned-output) holds that a
generation exists only alongside a real production event. Without that, a five-member group
would churn a generation per member per rotation, all holding the same bytes.
