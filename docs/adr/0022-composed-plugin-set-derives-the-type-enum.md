# The credential `type` enum is derived from the plugin set a build was composed with

Each plugin is its own Nix package carrying its own dependency closure. Which plugins a
given cryptid build was composed with is therefore known at build time, and that composed
set is what derives the valid values of a credential's `type` — a build wiring in only
`pgp` has a `type` enum of exactly `["pgp"]`; a build wiring in `pgp`, `age`, and `ssh` has
all three. This is the same mechanism
[ADR-0016](0016-vault-provider-enum-derived-from-build-composition.md) already established
for `vault.provider`, and the same schema-of-schemas pattern from
[ADR-0012](0012-schema-is-a-nix-module-system-with-a-shared-base.md) that has each plugin
contribute its own options on top of the shared credential base. The two halves were each
described separately in the docs and never connected; this connects them.

A consequence worth naming: `schema.md`'s validation list has "a credential references an
unknown plugin" as something the schema refuses at evaluation. Under this decision that
case stops being a check core performs and becomes structurally unrepresentable — an
undeclared `type` is not a value the enum admits, so the module system rejects it without
cryptid writing any validation for it. Plugins are runtime dependencies of cryptid in the
ordinary packaging sense, but the *set* of them is closed at build time.

**Considered:** naming the plugin package directly in the schema (`type = pkgs.cryptid-pgp`
or similar). Rejected — evaluating the schema would then require evaluating Nix packages,
which couples reading a declaration to instantiating a package set and makes the schema
unusable as the plain, inspectable document [schema.md](../schema.md) wants it to be. A
plain string keeps the declaration readable and keeps evaluation cheap.

**Considered:** a freeform string resolved by searching `$PATH` for a matching plugin
executable at runtime. Rejected for the same reason ADR-0016 rejected it for backends: it
trades a closed, self-contained build for an environment-discovered dependency, which is a
materially weaker statement about what a given cryptid build can actually do, and it means
a typo in `type` surfaces as a missing executable at apply time instead of a refusal at
evaluation time.
