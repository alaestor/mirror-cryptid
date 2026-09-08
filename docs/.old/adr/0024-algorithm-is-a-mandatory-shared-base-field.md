# Every credential records its algorithm, and core compares it without interpreting it

> **Superseded by [ADR-0038](0038-judgment-follows-scope.md).** Every credential still
> records its algorithm, mandatorily and with no default; the field moved out of the
> shared base into the owning plugin's `config`, and the comparison moved with it.

[schema.md](../schema.md#algorithm-compatibility) argues that a credential must record
its concrete algorithm or recipient type, and gives the live reason: the age break-glass
key was generated as post-quantum while `age-plugin-yubikey` handles only conventional
recipients, so the two cannot be encrypted to together and the break-glass key is not
actually a break-glass key. `algorithm` is therefore a mandatory field on the shared
credential base, with no default, alongside `rotationCadence`
([ADR-0005](0005-no-protocol-level-defaults.md)).

The value belongs to the plugin's vocabulary, not core's. `ed25519`, `rsa4096`,
`x25519`, `mlkem768x25519` — core reads none of them. All core does is compare them for
equality when a group sets `policy.mutually-encryptable`, and refuse the group when its
members disagree. That is the whole mechanism, and it is enough to catch the bug above at
evaluation time.

Equality is a deliberately blunt instrument. It is conservative in the safe direction:
two credentials that genuinely interoperate but record different strings are refused,
which is a false refusal an operator can see and argue with, while the failure mode it
prevents is a group whose members cannot decrypt what was encrypted to it. A plugin that
knows better can narrow this later by layering its own assertion, because the field lives
in the plugin's vocabulary precisely so the plugin can reason about it.

Keeping the *field* in the shared base rather than in each plugin is the one place this
sits awkwardly with [ADR-0012](0012-schema-is-a-nix-module-system-with-a-shared-base.md),
which says core owns only what is universally true. Every credential does have an
algorithm, though, and the cross-credential check needs to read it without knowing which
plugin produced it. The alternative is core reaching into plugin-specific option names,
which is worse.

**Considered:** letting core interpret algorithm names, with a compatibility table.
Rejected — that is [ADR-0006](0006-algorithm-choice-is-policy-compatibility-is-protocol.md)'s
line exactly. Which algorithm to use is policy and belongs to the operator; core's job is
to hold the protocol invariant that a group's members interoperate. A table in core would
need updating every time a plugin gains a recipient type, and would be wrong in the
interval.

**Considered:** deferring the check to `proof`'s functional round-trip, since `proof`
would catch a broken group empirically. Rejected as *sufficient*, kept as complementary.
`proof` runs against real material and cannot run before the material exists, and
schema.md's whole argument for Nix is refusal before anything touches hardware.
