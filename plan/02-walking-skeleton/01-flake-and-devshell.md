---
tags:
  - type/plan/task
  - scope/nix
status: todo
spec: []
blocked-by: []
---

Stand the repo up as a flake. Nothing exists yet — this is the first line of code in the
project.

The toolchain is named in [tooling.md](../../docs/tooling.md#tool-selection) and is not
up for rediscovery: `sq`, `oct`, `sqop`, `cryptsetup`, `age`, `age-plugin-yubikey`,
`ssh-keygen`, `ykman`, `paperkey`, `qrencode`. Pin it via `flake.lock`. The build wraps
cryptid's `$PATH` with those exact store paths so cryptid's own code does ordinary
lookups by name — pinning lives in how the build composes `$PATH`, never in cryptid's
logic.

Core is Python, standard library only
([ADR-0020](../../docs/adr/0020-core-and-first-party-plugins-are-python.md)), so its
closure should be CPython and the wrapped `$PATH` and nothing else. Resist adding a
dependency here; a third-party library in core is a decision, not a convenience.

**Undecided, and this task's to make:** whether the flake is plain, `flake-parts`, or
dendritic with `import-tree`. Each plugin becoming its own package
([ADR-0022](../../docs/adr/0022-composed-plugin-set-derives-the-type-enum.md)) argues for
a structure that composes modules cleanly, since the composed set has to derive both the
`type` and `vault.provider` enums. Ask before committing to one — there are skills for
all three shapes.

> [!CAUTION]
> Nix flakes can't see untracked files. Stage new files as you create them or evaluation
> will fail in ways that look like bugs in your code.

> [!NOTE]
> `git`-as-generation-history is parked in
> [unplanned-feature-ideas.md](../../docs/unplanned-feature-ideas.md). The versioning
> mechanism being built is the `@N`-plus-write-timestamp scheme in
> [state.md](../../docs/state.md); don't let the repo's own git history creep into it.

# Tasks
- [ ] Decide flake structure (plain / flake-parts / dendritic) with the user
- [ ] `flake.nix`, `flake.lock`, pinned toolchain
- [ ] Dev shell carrying the toolchain
- [ ] Formatter and a `nix flake check` that runs it
- [ ] Python packaging for `cryptid` core, stdlib only, `$PATH` wrapped at build
- [ ] `.gitignore` and staging discipline verified against a clean clone
