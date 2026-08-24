---
tags:
  - type/plan/task
  - scope/nix
status: done
blocked-by: []
---

Stand the repo up as a flake. Nothing exists yet — this is the first line of code in the
project.

## Structure: flake-parts, dendritic, via vendored nucleus

Settled; don't relitigate. `nucleus/` is vendored at the repo root and is a flake-parts
module that collects `inputs` declared by individual modules, renders `flake.nix` from
them, and checks the committed `flake.nix` against the regenerated one with a diff during
`nix flake check`. `nucleus/list-modules.nix` walks `modules/` for discovery, skipping any
path segment prefixed `_`.

The deciding argument was
[ADR-0022](../../docs/adr/0022-composed-plugin-set-derives-the-type-enum.md) and
[ADR-0016](../../docs/adr/0016-vault-provider-enum-derived-from-build-composition.md),
which promise that adding a plugin or backend means *writing a module*, not editing a
central list. A monolithic `flake.nix` would keep that promise only halfway — core's
schema would stay untouched and the flake would need editing every single time.

Nucleus's `flake.modules.<class>.<name>` option is already the shape those ADRs need:
`flake.modules.cryptidPlugin.pgp` and `flake.modules.cryptidBackend.luks` compose into an
attrset whose `attrNames` **is** the enum. Derive both enums from that directly rather
than maintaining a parallel list.

Per-module `inputs` is the other reason it fits: each plugin carries its own dependency
closure, so the `age` plugin module declares `age-plugin-yubikey`'s input locally instead
of a central input block accumulating every plugin's dependencies.

Bootstrap with `nucleus/bootstrap.sh` from the repo root. It copies
`nucleus/bootstrap-flake.nix` over `flake.nix`, runs `.#write-flake --no-check`, then
locks. After that, `flake.nix` is a **generated artifact** — edit the module that produces
it and regenerate, never the file itself. That is
[ADR-0004](../../docs/adr/0004-generated-documentation-never-hand-maintained.md)'s posture
applied to the build system, the same way `RECOVERY.md` is generated from rule definitions.

## Toolchain

Named in [tooling.md](../../docs/tooling.md#tool-selection) and not up for rediscovery:
`sq`, `oct`, `sqop`, `cryptsetup`, `age`, `age-plugin-yubikey`, `ssh-keygen`, `ykman`,
`paperkey`, `qrencode`. Pin via `flake.lock`. The build wraps cryptid's `$PATH` with those
exact store paths so cryptid's own code does ordinary lookups by name — pinning lives in
how the build composes `$PATH`, never in cryptid's logic.

Core is Python, standard library only
([ADR-0020](../../docs/adr/0020-core-and-first-party-plugins-are-python.md)), so its
closure should be CPython and the wrapped `$PATH` and nothing else. Resist adding a
dependency here; a third-party library in core is a decision, not a convenience.

## Module layout

Roughly twelve files at full build, nine of which exist by the end of this segment:

```text
modules/
├── core/{package,schema,devshell,formatter,checks}.nix
├── plugins/{pgp,age,ssh,yubikey}.nix
├── backends/{luks,age-tarball}.nix
└── lib/eval-schema.nix
```

Only `core/*`, `plugins/pgp.nix`, `backends/{luks,age-tarball}.nix`, and
`lib/eval-schema.nix` are this segment's business. Create the tree now so later tasks add
a file rather than reorganize.

> [!CAUTION]
> Nix flakes can't see untracked files. Stage new files as you create them or evaluation
> will fail in ways that look like bugs in your code. This bites hardest with nucleus,
> whose discovery reads the directory: an unstaged module is simply invisible.

> [!NOTE]
> `git`-as-generation-history is parked in
> [unplanned-feature-ideas.md](../../docs/unplanned-feature-ideas.md). The versioning
> mechanism being built is the `@N`-plus-write-timestamp scheme in
> [state.md](../../docs/state.md); don't let the repo's own git history creep into it.

> [!IMPORTANT]
> A module may *use* another flake's input lazily — `inputs.foo.packages.<system>.bar`
> inside a `perSystem` — but it may not `imports = [ inputs.foo.flakeModule ]`.
> `nucleus/bootstrap-flake.nix` carries only `nixpkgs` and `flake-parts`, and imports are
> forced during rendering, so an external flake module makes the clean-clone bootstrap
> unevaluatable. This is why the formatter is treefmt from nixpkgs configured in-repo
> rather than the `treefmt-nix` flake module. Plugins declaring their own dependency
> closure are unaffected: a package reference is lazy.

# Tasks
- [x] Stage `nucleus/`, run `nucleus/bootstrap.sh`, commit the generated `flake.nix`
- [x] `modules/` tree created, discovery confirmed against a deliberately `_`-prefixed path
      (`modules/_ignored/discovery-guard.nix` is a bare `throw`; evaluation succeeding
      *is* the confirmation). `lib/eval-schema.nix` is left to `03-schema-core`, and
      `core/project.nix` was added for `nucleus.enable`, the description, `systems`, and
      the two inputs every module assumes.
- [x] Pinned toolchain, `$PATH` wrapped at build rather than resolved in cryptid's logic
      — `cryptid.tools` keys each pinned package by the binary name cryptid invokes, and
      `checks.toolchain` asserts the mapping still holds.
- [x] Dev shell carrying the toolchain
- [x] Formatter, plus a `nix flake check` that runs it and nucleus's own diff check —
      `nucleus/` and the generated `flake.nix` are excluded from formatting.
- [x] Python packaging for `cryptid` core, stdlib only
- [x] `flake.modules.cryptidPlugin` / `cryptidBackend` classes declared, enums derived from
      their `attrNames` — `nix eval .#lib` reports `["pgp"]` and
      `["age-tarball", "luks"]`.
- [x] Clean-clone check: bootstrap reproduces the committed `flake.nix` byte-for-byte
