# `proof` is a distinct, plugin-defined, touch-gated operation, not a `verify` mode or a static lint

`proof` is a new operation, separate from `verify`: a plugin-defined functional round-trip
check (encrypt/decrypt, sign/verify, SSH auth) confirming a credential and its derived
artifacts actually work, not just that they structurally exist. We considered two
alternatives: folding this into `verify` as a "deep" mode, and expressing
algorithm-compatibility as a static declared-metadata lint (the original plan, forward-noted
from `03-protocol`). Both were rejected — a metadata lint can't catch a failure the way a
genuine round-trip can (the live post-quantum/conventional break-glass bug is exactly a case
where the declared metadata itself was wrong), and folding proof into `verify` would either
force `verify` to lose its cheap/automatic/touchless character or make an expensive,
hardware-touching operation implicit and unbudgeted. `proof` applies only where there is a
meaningful joint operation to prove, costs a hardware touch so it's deliberately invoked
rather than automatic, and is purely ephemeral — no recorded outcome, since re-running it is
always cheap enough to serve as its own record.

> **Amended by [ADR-0043](0043-proof-is-mandatory-and-answers-per-target.md).** This ADR
> originally read "optional per plugin (present only where a plugin has a meaningful joint
> operation to prove)", and applicability was settled by the verb's absence. Building it
> showed applicability to be a property of the *target* rather than of the plugin, and an
> absent implementation to be indistinguishable from a broken one. `proof` is now mandatory
> and answers `proved`, `failed`, or `not-applicable` per target; the sentence above is
> rewritten to say what still holds. Nothing else in this decision changes.
This supersedes the mechanism described in
[ADR-0006](0006-algorithm-choice-is-policy-compatibility-is-protocol.md) ("the compatibility
check itself is a group-policy evaluation"); the protocol-level requirement that ADR states
(paired credentials must be compatible) still holds, `proof` is simply how it's checked.
