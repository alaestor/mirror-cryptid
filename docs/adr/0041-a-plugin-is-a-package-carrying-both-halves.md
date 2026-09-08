# A plugin is a Nix package carrying both its executable and its schema module

Today a plugin contributes two things by two different routes: an executable found on
`$PATH` ([ADR-0021](0021-plugin-wire-format-is-json-on-stdio.md)), and a schema module
registered by `path` directly in this flake
([ADR-0022](../.old/adr/0022-composed-plugin-set-derives-the-type-enum.md)). Only the first route is
open to a third party — a stranger can put an executable on `$PATH`, but cannot put a
`path` into `modules/core/package.nix`'s generated evaluator, because `deferredModule`
coercion (and any other module-system value) can't cross out of this flake the way a
package reference can. This closes that gap: cryptid's package now takes plugins as
**`official-plugins`/`thirdparty-plugins`, both `listOf package`**, both defaulting
sensibly (`official-plugins` defaults to `[ cryptid-plugin-pgp ]`, `thirdparty-plugins`
to `[ ]`) and both overridable downstream. The split is purely ergonomic — it lets a
downstream add without clobbering the defaults — and has no mechanical meaning: both
lists may be empty, everything could be passed in either one, and the two meet in exactly
one `++` and are never told apart after it.

A plugin package carries both halves in one output: the executable in `bin/`, and its
schema module at `share/cryptid/<name>/plugin.nix`, namespaced by name so accompanying
state has somewhere to live and the output stays composable by hand outside Nix. The
composed list *is* the `type` enum a real build's schema is checked against —
`attrNames` of a registration attrset stops being the source of truth for what cryptid
itself runs with.

That statement needs one carve-out, discovered while implementing rather than while
designing: this flake's own devtool checks (`checks.schema`'s fixture corpus,
`flake.lib.evalSchema`) keep a *second*, deliberately separate, pure-eval registry —
`cryptid.plugins : attrsOf path`, unchanged from before this decision — because they
evaluate a plugin's schema module directly, in-process, at bare Nix-evaluation time
(`builtins.tryEval` over every fixture, no subprocess), and need to merge in synthetic
test-only plugins no package will ever ship. Reading a package's `share/` output that way
would force-build the package as a side effect of evaluation (confirmed empirically: a
minimal `import "${drv}/x"` outside a builder does trigger a build), which is exactly the
IFD this decision otherwise avoids. So an official plugin now needs registering twice —
once as a plain path for the eval-time devtool corpus, once as a package for the
composed runtime set — both pointing at the same underlying schema-module file, never two
independently authored copies. This is a known wart, kept for now rather than solved:
see the last **Considered** entry below.

**The name has exactly one source: `pname`, shaped `cryptid-plugin-<name>`.** The name is
load-bearing twice over — it is the `type` enum entry and it derives the
`cryptid-plugin-<name>` executable — so it cannot come from two places. `pname` is
already known without building anything, which rules out the alternative of discovering
the name from the `share/` directory listing: `readDir`ing a package's output is
import-from-derivation, and the whole point of referencing `share/cryptid/<name>/
plugin.nix` is that it stays a **string** interpolated into the generated evaluator
(`modules/core/package.nix`), exactly as `./_schema/pgp.nix` was referenced before —
`${pkg}` in that string makes `pkg` an ordinary build dependency of the evaluator
derivation, never something the flake evaluates the contents of *in that generated
evaluator's own construction*. The actual `import` still happens at genuine cryptid
runtime. This is why ADR-0013's "editing a schema rebuilds nothing" survives unchanged:
nothing about this decision moves when an operator's schema is read, only where a
plugin's own module path comes from. (The devtool registry above is a second, narrower
exception to "the flake never reads plugin content at eval time" — it does, deliberately,
for a path that never touches a package.)

Relatedly, `checks.unit` — which, unlike the fixture corpus, wants the *real* composed set
with no synthetic additions — moves from computing its test manifest via a bare eval-time
call to shelling out to the same generated evaluator `manifest.py` calls at genuine
runtime (`nix-instantiate --eval --strict --json --argstr file ... <evaluator>`), inside
its own builder. That makes the plugin package an ordinary build dependency of the check
derivation instead of an eval-time import, and has the side benefit of testing the real
runtime path instead of a parallel eval-time shortcut that only ever worked because
plugins used to be plain files.

`mkCryptidPlugin` is the builder every plugin — first-party or third-party — is expected
to use: given a name and a schema module, it produces the `share/cryptid/<name>/
plugin.nix` output itself, so a package built with it cannot have zero, two, or a
misplaced schema module. A package that hand-rolls its own derivation instead of using
the builder and gets the layout wrong fails at the point cryptid actually tries to import
it — a runtime failure, not an evaluation-time refusal, which is the same posture
[ADR-0021](0021-plugin-wire-format-is-json-on-stdio.md) already accepts for a third-party
executable that doesn't speak the wire protocol correctly: language-agnosticism means
cryptid cannot statically verify a third party's artifact either way, and the deferred
conformance harness (`plan/README.md`) is what eventually covers that gap. **Collisions
between two distinct plugin packages are a different case** and are caught at evaluation
time, by an assertion over `pname`s at the point `official-plugins ++ thirdparty-plugins`
composes — no building required, since `pname` is a plain derivation attribute.

A direct consequence: first-party `pgp` can no longer ship as an entry point of the main
`cryptid` derivation (`pyproject.toml`'s `cryptid-plugin-pgp` script living in the same
package as `cryptid` itself) — its `pname` would be `cryptid`, not `cryptid-plugin-pgp`,
which the name convention above requires. `pgp` becomes its own package output, built
with `mkCryptidPlugin` like any third-party plugin would be, sharing the source tree and
language (ADR-0020 binds those, not the derivation) but not the derivation itself. This is
the concrete shape [ADR-0020](../.old/adr/0020-core-and-first-party-plugins-are-python.md)'s amendment
already anticipated: "packaging that composes first-party plugins the way a third-party
one composes is consistent with this decision, not a departure from it."

This does not extend to vault backends. A backend has no version of the asymmetry this
ADR fixes: per [ADR-0027](../.old/adr/0027-a-vault-backend-runs-inside-core-not-as-a-subprocess.md) a
backend is Python running inside core, registered as an ordinary in-tree flake module
(`modules/backends/luks.nix`) that already lives in the same derivation as the thing that
reads it. There is no `$PATH`-external boundary to cross, so nothing here generalizes to
`vault.provider`, which stays exactly as
[ADR-0016](../.old/adr/0016-vault-provider-enum-derived-from-build-composition.md) already settled it.

**Amendment (yubikey device plugin, plan/08):** this ADR's "the name is load-bearing
twice over" holds for a *credential* plugin, whose name is genuinely both the `$PATH`
executable and a `type` enum entry. A device plugin
([plugins.md](../plugins.md#device-plugins-the-token-itself)) is found on `$PATH` the
same way, by `cryptid-plugin-<name>`, but is never a `type` — `devices`, `deviceSecrets`,
and `materializations` are schema core already owns
([ADR-0022](../.old/adr/0022-composed-plugin-set-derives-the-type-enum.md) governs the credential
`type` enum specifically, not every plugin package cryptid ever runs). Composing it
through `official-plugins`/`thirdparty-plugins` would force it into that enum anyway,
since that same list is also the schema evaluator's `plugins` argument. `cryptid-plugin-
yubikey` is therefore composed through a third, parallel list, `cryptid.device-plugins`
(`modules/core/schema.nix`), which contributes to the composed `$PATH` exactly like
`pluginPackages` does but is never read by the evaluator. It is not built with
`mkCryptidPlugin` either — that builder's whole job is attaching the `share/cryptid/
<name>/plugin.nix` a `type`-enum entry needs, which a device plugin has no use for — so
`modules/plugins/yubikey.nix` builds it as an ordinary `buildPythonApplication` instead,
naming it `cryptid-plugin-yubikey` by hand to keep the one executable-name convention
this ADR still holds it to.

**Considered:** discovering a plugin's name and layout by `readDir`ing its `share/`
output at flake-eval time, letting a plugin package be shaped however it wants under a
convention rather than a builder. Rejected — this requires import-from-derivation, which
this decision specifically avoids, and it gives up the "malformed is impossible for
anyone using the builder" property for no benefit over a fixed convention.

**Considered:** a separate declared name (`passthru.cryptidPluginName` or repurposing
`meta.mainProgram`) instead of deriving the name from `pname`. Rejected — either
introduces a second place the name could be typed, which is exactly the "two sources of
the name is one too many" failure mode the name's dual load-bearing role (enum entry,
executable name) can't tolerate. `pname` was already the de facto convention
(`cryptid-plugin-pgp` in `pyproject.toml` today); this just makes it load-bearing on
purpose.

**Considered:** no shared builder, only documenting the required `share/` layout.
Rejected — this converts a guarantee ("malformed is impossible by construction") into a
convention every plugin author has to remember and get right by hand, for a cost
(`mkCryptidPlugin`) that is small and shared once.

**Considered:** rewriting `checks.schema`'s fixture corpus to shell out to
`nix-instantiate` per fixture too, so the devtool registry could be retired entirely and
`official-plugins`/`thirdparty-plugins` become the *only* registration. Rejected, for
now — the corpus's `builtins.tryEval` + `deepSeq` design is fast and simple precisely
because it never leaves the evaluator, and it freely merges synthetic test-only plugins
(`testPlugins` in `tests/schema/default.nix`) that no package will ever ship; replacing
that with dozens of subprocess calls per `nix flake check` is a real cost for no
correctness gain, since nothing about *this* devtool's job requires the packaged form.
Accepted as a known asymmetry rather than a settled answer: dual-registering an official
plugin (once as a path, once as a package around the same file) is a little odd, and a
cleaner single-registration shape may exist. Revisit if it becomes an actual source of
drift rather than a cosmetic one.
