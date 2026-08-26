---
tags:
  - type/plan/task
  - scope/nix
status: done
blocked-by: []
---

Settle what a plugin *is* as a build artifact, before any of it is built. The shape below
is where the discussion landed on 2026-08-25; it is context for the grilling, not a
decision the grilling should rubber-stamp.

## Where it stands today

One plugin exists: `pgp`. `modules/plugins/pgp.nix` registers it, which is what puts `pgp`
in the `type` enum ([ADR-0022](../../docs/adr/0022-composed-plugin-set-derives-the-type-enum.md)),
and `cryptid-plugin-pgp` is an entry point of the cryptid package itself, found by an
ordinary `$PATH` lookup like any third-party plugin would be
(`modules/core/package.nix`). `luks` and `age-tarball` are vault *backends*, not plugins —
in-process Python, no subprocess protocol ([ADR-0027](../../docs/adr/0027-a-vault-backend-runs-inside-core-not-as-a-subprocess.md)).

The asymmetry: `cryptid.plugins` is `attrsOf path`, and `modules/core/package.nix` bakes
each of those paths into the generated runtime evaluator. The option is typed as `path`
rather than `deferredModule` precisely because the evaluator has to reach the module from
*outside* this flake. A third party can put an executable on `$PATH`; it cannot put a path
into that generated file. So the wire protocol is language-agnostic by design while the
schema half is not composable at all from outside.

## The shape proposed

Cryptid's package takes plugins as **lists of packages**, not module paths:

- `official-plugins` and `thirdparty-plugins`, both defaulting sensibly, both
  overridable downstream.
- The split is **purely ergonomic** — it lets a downstream add without clobbering our
  defaults. There is no mechanical distinction between the two: everything could be
  passed in either one, both may be empty (a valid if impractical build), and the two
  lists meet in exactly one `++` and are never told apart after it. Document this
  explicitly, or the distinction being eliminated grows back as a conditional somewhere.
- A plugin package carries **both halves**: the executable in `bin/`, and its schema
  module at a known path inside the same output —
  `share/cryptid/<plugin-name>/plugin.nix`. Namespaced by plugin name rather than a flat
  `share/cryptid/plugin.nix` so accompanying state has somewhere to live, and so the
  outputs stay composable by hand on a non-Nix system. Such systems are not officially
  supported; the layout costs nothing and being inconsiderate here would be a choice.
- The composed list then *is* the enum. `attrNames` of a registration attrset stops being
  the source of truth.

Nucleus's prohibition on external `flakeModule` imports does not bind this: a package
reference is lazy where an `imports` entry is not, so nothing external needs importing.
Nucleus is vendored and therefore negotiable, but if package references suffice, that
negotiation should not be opened.

## Questions to settle

- What reads `share/cryptid/<name>/plugin.nix`, and when? The evaluator is generated at
  build time from a set known then; a list of packages is also known then. Confirm the
  runtime schema evaluation story survives intact, since editing a schema must keep
  rebuilding nothing ([ADR-0013](../../docs/adr/0013-app-home-schema-is-cryptids-sole-operating-source-of-truth.md)).
- Where does the plugin's *name* come from — `meta.mainProgram`, the `share/` directory
  entry, `pname`, or a declared attribute? Two sources of the name is one too many, and
  the name is load-bearing: it is the `type` enum entry and it derives the
  `cryptid-plugin-<type>` executable both.
- What refuses a malformed plugin package, and where? A package with no
  `share/cryptid/*/plugin.nix`, two of them, or a name that collides with another
  plugin's.
- Does the conformance harness's YAGNI gate move? `plan/README.md` puts it after the
  third plugin, on the grounds that the shape is not yet known. If first-party
  composition starts exercising the third-party path, some of that unknown resolves
  early — but one plugin composing through a general channel is still one plugin.
- Does `docs/plugins.md` grow a distribution section, or does this belong in
  `docs/tooling.md`? Whichever owns it, only one does.
- Does the backend interface follow? Backends are Python inside core today
  (ADR-0027) and `vault.provider`'s concrete shape — string/enum vs. a Nix package — was
  left open all the way back in [[plan/01-grilling/07-plugins]]. This proposal answers
  that question for plugins; whether the same answer is right for backends is not
  automatic, and the grilling from `06-state` deliberately left it open.

## Prior art in this repo

[[plan/01-grilling/07-plugins]] carried an undecided item forward: "`vault.provider`'s
concrete shape (string/enum vs. a Nix package) is undecided". That is the same question
this task asks about credential plugins. Read that task's carried decisions before
starting; some of this may already have been argued.

# Tasks
- [x] Read `docs/plugins.md`, `docs/schema.md`, ADR-0020, ADR-0021, ADR-0022, and
      [[plan/01-grilling/07-plugins]]'s carried decisions
- [x] Settle the package layout, including the name's single source of truth
- [x] Settle the `official-plugins`/`thirdparty-plugins` interface and write down that
      the split is ergonomic only
- [x] Settle what refuses a malformed or colliding plugin package, and where
- [x] Decide whether backends follow, or stay Python-inside-core
- [x] Decide whether the conformance harness's gate moves
- [x] ADR for the registration channel, if the decision is hard to reverse (it is)
- [x] Update whichever of `docs/plugins.md` / `docs/tooling.md` owns distribution
- [x] Write the implementation task(s) this grilling turns out to need

> [!NOTE]
> Grilled and settled 2026-08-26, recorded in
> [ADR-0041](../../docs/adr/0041-a-plugin-is-a-package-carrying-both-halves.md):
> `official-plugins`/`thirdparty-plugins` (`listOf package`, ergonomic split only,
> `[ cryptid-plugin-pgp ]` / `[ ]` defaults); the name's single source is `pname`
> (`cryptid-plugin-<name>`), never a `share/` directory listing (that needs
> import-from-derivation, which this whole shape avoids — the generated evaluator only
> ever string-interpolates the schema module's path, exactly as it does today);
> `mkCryptidPlugin` makes a malformed single package's layout unrepresentable, a
> name-collision *between* packages is an eval-time assertion over `pname`s; backends do
> not follow (no `$PATH`-external boundary to fix, per ADR-0027); the conformance
> harness's third-plugin gate does not move; distribution documentation lives in
> `docs/tooling.md` (`#plugin-distribution`), not `docs/plugins.md`. Direct consequence:
> first-party `pgp` splits out of the main `cryptid` derivation into its own package,
> since its `pname` must become `cryptid-plugin-pgp`. Implementation is
> [[plan/03-plugin-distribution/02-implement-plugin-packaging]].
>
> Not litigated here, flagged for later: the user noted the conformance harness "should
> happen rather soon" since `age`/`ssh` are core targets — this doesn't move the gate
> (still after the third plugin) but is a priority signal for sequencing work after this
> segment, not a design change to this task's own scope.
>
> **Amendment, same day, discovered while planning the implementation task:** the
> original "nothing new reads a plugin's schema module at flake-eval time" claim
> overclaimed — `checks.schema`'s fixture corpus and `flake.lib.evalSchema` already do,
> today, as bare in-process Nix evaluation, and moving the schema module into a package's
> `share/` output would make that IFD (confirmed empirically). Resolved by keeping
> `cryptid.plugins : attrsOf path` alive as a second, deliberately separate, pure-eval
> devtool registry alongside the packaged `official-plugins`/`thirdparty-plugins` set —
> an official plugin now registers twice, pointing at the same underlying file. Recorded
> as a known wart in ADR-0041 rather than solved outright, per the user's own read: "the
> dual-registration is a little weird and there may be a better way, but let's do it like
> that for now." `checks.unit` additionally moves off its own eval-time shortcut to
> shelling out to the real generated evaluator, matching `manifest.py`'s own runtime
> invocation. See [[plan/03-plugin-distribution/02-implement-plugin-packaging]] for the
> resulting task shape.

> [!NOTE]
> [ADR-0020](../../docs/adr/0020-core-and-first-party-plugins-are-python.md) was amended
> on 2026-08-25 to say that its binding is on language and source tree, not on packaging.
> The original phrasing said first-party plugins are Python "in the same tree", which had
> come to be read as the same *derivation* — a packaging claim the ADR never reasoned
> about. Amended rather than superseded because it was a defect in the writing, not a
> decision that changed; a future ADR here should not have to argue about what a sentence
> meant instead of what to do.
