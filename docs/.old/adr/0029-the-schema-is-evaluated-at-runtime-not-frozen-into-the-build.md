# The schema is evaluated at runtime; a build settles the plugin set, not the schema

[ADR-0013](0013-app-home-schema-is-cryptids-sole-operating-source-of-truth.md) puts the
schema in the app home, and [schema.md](../.old/schema.md) has core reading a frozen manifest.
Both are true at once only if something evaluates the one into the other, and the choice of
*when* decides what an operator has to do after editing a declaration.

Freezing the manifest at build time makes a schema edit take effect on the next rebuild
rather than the next command. That is a build input wearing a source-of-truth's clothes:
the file in the app home would no longer be what cryptid operates from, and the two could
disagree indefinitely without saying so. So the manifest is produced at runtime. The
package generates a Nix expression into the store with the composed plugin and backend sets
baked into it, and core hands that file to `nix-instantiate` along with the schema's path.

What a build settles is the plugin set — which is exactly what
[ADR-0022](../.old/adr/0022-composed-plugin-set-derives-the-type-enum.md) and
[ADR-0016](../.old/adr/0016-vault-provider-enum-derived-from-build-composition.md) already say a build
settles. Adding or removing a plugin is a rebuild. Editing a schema is not.

Two consequences are worth stating. Nix is now a runtime dependency and joins the pinned
toolchain, which costs nothing on the ISO and would be a real cost anywhere Nix is absent —
that is the decision to revisit if cryptid ever has to run somewhere it cannot evaluate.
And a composed plugin registers its schema module by *path*, through `cryptid.plugins`,
because the generated file has to reach that module from outside the flake; an inline
module evaluates fine within the flake and is unreachable from the store file, so the
build refuses it rather than producing an evaluator that fails on first use.

Evaluation is per invocation, with no cached manifest in the app home. A cache would need
an invalidation story, and the thing it would be keyed on — the schema file — is the thing
being read anyway. If evaluation ever becomes slow enough to notice, that is the point to
add one, and the cache belongs in the app home where `cat` can find it.

**Considered:** a `cryptid schema freeze` the operator runs after editing. Rejected — it
adds a step whose only failure mode is forgetting it, and a stale manifest is precisely the
disagreement ADR-0013 exists to prevent.
