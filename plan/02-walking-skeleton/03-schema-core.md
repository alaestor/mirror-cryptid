---
tags:
  - type/plan/task
  - scope/core/schema
status: todo
spec: []
blocked-by:
  - "[[plan/02-walking-skeleton/01-flake-and-devshell]]"
---

The schema as a Nix module system: a small, genuinely type-agnostic shared credential
base, with each plugin layering its own `options`/`config` on top and `type` selecting
which module applies. See [schema.md](../../docs/schema.md) and
[ADR-0012](../../docs/adr/0012-schema-is-a-nix-module-system-with-a-shared-base.md).

Nix's value here is **evaluation-time refusal**, not codegen. A schema that should fail
must fail before anything touches hardware. `schema.md`'s validation list is the
acceptance criteria, and the honest way to build it is a fixture corpus of schemas that
*must not* evaluate — a validator with no failing test proves nothing.

Both enums derive from build composition rather than a hardcoded list: `type` from the
plugin set ([ADR-0022](../../docs/adr/0022-composed-plugin-set-derives-the-type-enum.md)),
`vault.provider` from the backend set
([ADR-0016](../../docs/adr/0016-vault-provider-enum-derived-from-build-composition.md)).
With only `pgp` composed in, `type`'s enum is exactly `["pgp"]` and that is correct.

Evaluation produces the **frozen manifest** (JSON) core reads at runtime. The manifest
lands in `/nix/store` and is world-readable: **public by design, so nothing sensitive
goes in it** — fingerprints, public keys, and structure only.

Cryptid reads its schema from the app home directory, never from a flake or a dotfiles
repo ([ADR-0013](../../docs/adr/0013-app-home-schema-is-cryptids-sole-operating-source-of-truth.md)).
An operator's own outer source of truth is entirely outside cryptid's scope.

> [!NOTE]
> The module system rejects undeclared options by default, which means the parked
> `extension.<name>` escape hatch in
> [unplanned-feature-ideas.md](../../docs/unplanned-feature-ideas.md) isn't merely
> unbuilt — it is actively *refused*. Accept that deliberately and say so in the module,
> so the day someone wants it, it reads as a decision rather than an accident.

# Tasks
- [ ] Shared credential base: `type`, `purpose`, `exposure`, `device`/`host`, `recovery`,
      `class`, `rotationCadence`, `meta.description`
- [ ] Plugin option layering keyed on `type`; `pgp`'s `identity` and native `expiry` live
      in the plugin module, not core
- [ ] `groups` and `outputs` blocks, `vault.provider`, mandatory `schemaVersion`
- [ ] `type` and `vault.provider` enums derived from the composed module sets
- [ ] Every refusal in `schema.md`'s validation list, each with a fixture that must fail
- [ ] Frozen manifest emitted as JSON, with nothing sensitive in it
