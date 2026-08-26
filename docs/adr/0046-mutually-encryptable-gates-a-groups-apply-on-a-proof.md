# `policy.mutually-encryptable` gates a group's apply on a proof

The option's own wording is behavioral — *"every member of this group must be usable as a
recipient alongside every other member"* — but its only enforcement is an evaluation-time
equality check over the members' `algorithm` strings, contributed by the owning plugin's
schema module. That check is worth keeping and is not what the option says. It compares what
was declared; the option asserts something about what works.

So the flag acquires an apply-time job: a group that sets it commits its materialization
only if `proof` against that materialization succeeds, which is
[ADR-0044](0044-a-plugin-proof-gates-its-own-irreversible-apply.md)'s gate applied to a
derived output rather than a generative one. For `age` this is close to free and unusually
honest, because age enforces the property itself: stanza labels constrain which recipients
may share a file, a `postquantum`-labeled stanza may not co-exist with an unlabeled one, and
the client refuses the mismatch. The live break-glass bug was never "encrypted but
undecryptable"; age would have declined to encrypt. Proving the group is therefore not
cryptid re-implementing a compatibility table, it is cryptid asking the tool.

The evaluation-time check stays as the cheap pre-refusal, which is
[schema.md](../schema.md#validation)'s whole argument for Nix: refuse before anything runs.
Equality between algorithm strings also stops being the blunt instrument
[ADR-0024](0024-algorithm-is-a-mandatory-shared-base-field.md) described, at least for
`age` — age's rule *is* exact label-set agreement with no partial overlap, so equality
models it faithfully rather than approximating it conservatively.

**Considered:** proof-gating every group's apply. Rejected — a group with no encryption to
attempt, `signs-on-my-behalf`, would be gated on a check that answers `not-applicable`, and
a gate that is usually vacuous teaches operators to ignore it. The flag is the operator
asking for the guarantee to be enforced rather than merely asserted, and groups that want it
say so. This is not a claim that a signing group has nothing to prove: it does, and
[ADR-0030](0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md) says what.
Proving it is deliberate rather than automatic, which is the ordinary case.
