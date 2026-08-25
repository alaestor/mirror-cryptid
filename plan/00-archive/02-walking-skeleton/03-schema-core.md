---
tags:
  - type/plan/task
  - scope/core/schema
status: done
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
- [x] Shared credential base: `type`, `purpose`, `exposure`, `device`/`host`, `recovery`,
      `class`, `rotationCadence`, `meta.description` — plus `algorithm`, which the task's
      list omitted and `schema.md`'s "Algorithm compatibility" section demands. It is what
      makes `policy.mutually-encryptable` a real check
      ([ADR-0024](../../docs/adr/0024-algorithm-is-a-mandatory-shared-base-field.md)).
- [x] Plugin option layering keyed on `type`; `pgp`'s `identity` and native `expiry` live
      in the plugin module, not core. `identity.<name>.primary` names a declared
      credential rather than declaring one inline as `schema.md`'s sketch showed
      ([ADR-0025](../../docs/adr/0025-identity-references-a-declared-credential.md)).
- [x] `groups` and `outputs` blocks, `vault.provider`, mandatory `schemaVersion`. A group
      declares a filename plus a mandatory `class`; the directory is derived from
      state.md's layout
      ([ADR-0023](../../docs/adr/0023-artifact-paths-are-derived-not-declared.md)), which
      also makes mixed-type group membership a new refusal.
- [x] `type` and `vault.provider` enums derived from the composed module sets — the test
      runner composes an extra `signing-only` plugin, which exercises refusals needing a
      second plugin and demonstrates the enum following composition.
- [x] Every refusal in `schema.md`'s validation list, each with a fixture that must fail —
      `tests/schema/` reports 2 accepted, 16 refused, wired as `checks.schema`. "A
      `secret`-class artifact is placed in the public subtree" left the list instead of
      gaining a fixture: under ADR-0023 nobody writes a path, so it is unrepresentable,
      the same way ADR-0022 retired "unknown plugin".
- [x] Frozen manifest emitted as JSON, with nothing sensitive in it — `flake.lib.evalSchema`
      and `flake.lib.schemaManifestJSON`. `_module` and `assertions` are stripped;
      `directory`/`path` are derived into it.

Deviations worth carrying forward: `modules/core/project.nix` declares `options.flake.lib`
as `lazyAttrsOf raw` so more than one module can contribute to that freeform output, which
forced its body under an explicit `config = { ... }`. The schema modules live under
`modules/lib/_schema/`, where the `_` prefix keeps nucleus discovery out of them — they are
plain functions imported explicitly, not modules to be collected.
