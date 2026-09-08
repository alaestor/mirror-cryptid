# Schema is a module system: shared core, per-plugin options

The schema is Nix (attribute sets), not TOML/YAML/a bespoke DSL — the evaluator's
eval-time refusal (unknown plugin, incompatible group policy, dangling reference, a
cycle) is load-bearing, not decorative, and reproducing it outside Nix would mean
re-inventing a validator by hand. Within that, credential declarations are **not** one
flat, ever-growing attribute set owned entirely by core. Core defines a small, genuinely
type-agnostic shared base (`purpose`, `exposure`, `recovery`, `class`, `rotationCadence`,
`meta.description`); each plugin contributes its own `options`/`config` on top of that
base, in the same shape NixOS's own service modules layer type-specific options onto a
common `enable`/`package` base. `type` selects which plugin module's options apply to a
given credential.

This makes the schema a **schema-of-schemas**: the plugin, not core, owns anything that
isn't universally true of every credential type — PGP's `identity`/subkey-certification
relationship and its native `expiry` field are PGP-plugin concepts, not core ones, because
age and SSH credentials have neither. Core stays honest about what's actually universal
(every credential has a rotation cadence; not every credential has a cryptographic
expiry to set) instead of accreting one-off fields for each plugin that ships.

**Considered:** a flat core schema with every plugin's fields declared up front. Rejected
— every new plugin would grow the shared core forever, and fields that are true of one
type (`expiry`) would sit in a place implying they're true of all types, which they
aren't.
