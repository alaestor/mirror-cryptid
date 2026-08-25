# Artifacts are outputs with declared inputs; derived vs generative is vocabulary, not structure

`artifact-model.md` called the derived/generative split "the most load-bearing distinction
in the design", but nothing ever loaded on it: no schema field records it, no code branches
on it, and the `outputs` block that shipped instead declares `mechanism`, `inputs`, and
`class` with no notion of artifact kind at all. The split also conflated axes that do not
covary — a revocation certificate consumes no new entropy yet cannot be freely regenerated,
and a paperkey backup has the same shape — while its one remaining job in prose, deciding
where the confirmation gate belongs, was already done better by a verb's `requires:` block.
We are therefore demoting it: every artifact is an output, every output declares the inputs
it consumes, and the single structural fact the model asserts is that an output must be
reproduced when its inputs change.

The distinction that survives is a property of each *input*, not a category the artifact
belongs to: can it be read again at the moment the output needs rebuilding? Files usually
can; entropy, a hardware touch, and an operator's decision never can, which is what makes
minting irreversible without needing a special kind; and a secret key can be read now but
destroyed later, which is precisely why a revocation certificate must be produced in
advance. Treating entropy and decisions as inputs rather than as evidence of a second
artifact kind collapses the old special cases into one rule, and keeps the question
answering regenerability alone — storage location stays `class`, reachability stays
`exposure`, and prompting stays `requires:`, all of which are separately declared already.

We considered adding a third category for the produce-in-advance case and keeping the
binary otherwise, and rejected it because the counterexamples are all *derived* artifacts,
so the taxonomy would have been splitting on a property orthogonal to how the thing is
produced, and because `principles.md`'s legibility invariant warns against abstractions
introduced before the concrete cases demand them. The words "derived" and "generative"
remain accurate English and stay in the docs; they are no longer a classification anything
is sorted into. [ADR-0011](0011-irreversible-operations-commit-atomically.md) and
[ADR-0019](0019-device-secrets-are-vault-resident-artifacts.md) keep their decisions intact
under this reframing and are neither superseded nor reversed; both were amended in place —
retitled, and their prose rewritten — to remove terminology this decision retires, on the
grounds that an ADR carrying vocabulary the project no longer uses is a defect in the
record rather than a faithful account of it.
