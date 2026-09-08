# `requires:` is a ceiling in `describe` and binding in `plan`

[plugins.md](../plugins.md) has a plugin declare `requires:` per verb, and argues the case
well: a `probe` that claimed to need a touch would make `verify`'s touchless invariant false.
The `ssh` plugin found the granularity is still one level too coarse. A group's `plan`,
`apply`, and `probe` read public halves only; its `proof` signs, so it needs every member's
private key and therefore the open vault — but only for a *group* target, not for a lone
unminted one. Per-verb declaration can only state the union, which either over-declares (a
`proof` that always claims `vault-unlocked` makes the cheap case expensive and prompts for
nothing) or under-declares (the precheck passes and the plugin fails mid-invocation, which
is "fail before any mutation" being false).

So the declaration splits by what each consumer needs. **`describe`'s per-verb `requires:`
is a ceiling** — the most this verb could ever need, over any target — and is what core uses
for capability prechecks before it has resolved a target, and what the conformance harness
reads to decide which tier a verb is eligible for. A ceiling is a *bound*, not a
precondition: core does not satisfy it before calling a verb, and a verb is not refused for
being reached with it unmet. `plan` is the standing example — it declares `vault-unlocked`
and is called with the vault shut as a matter of course, because opening the vault to answer
the one verb that costs nothing to run would end that property. **`plan`'s `requires:` is binding**: it
is computed against resolved targets, it is what core budgets and prompts from, and it is
what `apply` will actually spend. `plan` already reports `requires:` and already receives
the resolved target, so this adds no verb and no round trip; it names which of the two
answers is authoritative for which question.

The corollary settles a behaviour two plugins disagreed about. With the requirement declared
and core prechecking it, **a plugin reached without its *binding* requirements met is being
called wrong**, and raises. Binding, not ceiling: the requirements at issue are the ones
`plan` computed against a resolved target and core then budgeted and prompted for, which
`apply` is entitled to assume were spent. It does not answer `not-applicable`. ADR-0043's tri-state is for
facts about a *target* — `not-applicable` means there is nothing about this target to prove,
permanently — and using it for "ask me again with the vault open" overloads the one channel
core reads into a place it cannot be distinguished from the other meaning. `plugin_ssh`
answers `not-applicable` today and `plugin_age` raises; `plugin_age` is right. Trying to bake
a cake with no ingredients is not the oven's fault.

Tier selection deliberately reads the ceiling rather than the binding answer. Tier
eligibility is a property of a verb, not of a fixture: the harness picks a tier before it
has a target to plan against, and a `probe` that might need hardware for some target cannot
be a fake-core-tier test even when the fixture in hand would not have needed it. A
conservative ceiling fails in the right direction; reading `plan` would let a suite drift
into never exercising the hardware tier and never notice.

**Considered:** a fourth verb answering per-target requirements. Rejected — `plan` already
computes exactly this against exactly these targets, and a second query would be a place for
the two answers to disagree.

**Considered:** a fourth `proof` result, `unavailable`, for "the answer is knowable but not
from here". Rejected — with the requirement declared and prechecked there is no legitimate
path to that state, so the result would exist only to describe a core bug, and a result field
that can report a protocol violation invites plugins to report protocol violations instead of
raising on them.
