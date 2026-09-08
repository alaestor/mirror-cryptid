# Any declared artifact is a verb target, and a group's materializer is derived

Core dispatches a verb by resolving a name to the plugin that owns it, and until now only
credentials could be resolved: `manifest.resolve()` reads `attributes["type"]`, which the
`groups` and `outputs` submodules never declared, so resolving a group raised `KeyError`
and nothing could materialize `recipients.txt` at all. A group is an artifact by every
other measure the model uses — it is declared, it has a `class`, it produces a file, and
[state.md](../state.md) versions it like any other output — so the fix is to let it be a
target rather than to invent a parallel path for it. Every verb accepts one; each plugin
answers for the ones that mean something and says so for the ones that do not.

Which plugin materializes a group is **derived, never declared**, on the same reasoning
[ADR-0023](0023-artifact-paths-are-derived-not-declared.md) used for paths: the members
already share a `type`, the evaluator already computes that set, and asking the operator to
restate it invites the two to disagree. The derived attribute is named `materializedBy`
rather than `type`, and the name is the decision. `type` on a group would assert that the
group *is* an age thing, which is a claim about its members;
`materializedBy` asserts only that this plugin builds the file, which is a claim about the
work. [artifact-model.md](../artifact-model.md#groups) records genuine crossover — an SSH
key usable as an age recipient, which `age` supports natively — as an unsolved gap that the
type-sharing rule forbids outright. Nothing here solves it, and the mixed-type refusal
stands with its fixture intact; the word is chosen so that relaxing the refusal later is an
argument about members rather than a contradiction of the attribute's own name. The
refusal's message is restated to match: the materializer must be unambiguous, and today the
only way it can be is a shared member type.

**Considered:** declaring `type` on a group. Rejected for ADR-0023's reason exactly.
**Considered:** having core read the first member's type at resolution time. Rejected — it
moves a schema fact into Python and recomputes it on every call, where the evaluator already
holds it and already asserts it is unique.

`outputs` is deliberately left unresolvable. Mechanism plugins do not exist, so a
mechanism-to-plugin mapping would be invented against nothing, and failing loudly on an
`outputs` target beats a mapping this segment cannot test.
