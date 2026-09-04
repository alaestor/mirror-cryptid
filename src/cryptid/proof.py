"""`proof`: the seventh verb, and the one core never gets to skip (ADR-0043).

Every plugin answers `proof` for every target it is handed, tri-state — `proved`, `failed`,
`not-applicable` — each with a reason. Applicability is a property of the *target*, not the
plugin, so `pgp` answers `not-applicable` for its lone certify-only primary rather than not
shipping the verb at all: absence of an implementation is indistinguishable from a broken
plugin, and `not-applicable` in the answer is not.

Composition is core's to walk, not a plugin's. A group proves after every member it names,
so that a plugin's own `proof` for a group never has to re-derive what its members already
established — `plugin_pgp`'s group is a merge of certificates, and it has nothing to certify
that a member's own `proof` has not already spoken for. Reading a group's declared members
out of the manifest is not recursion; a plugin only ever sees the one target it was called
about.

`proof` never mutates and it is not the gate on `apply` — that gate is inside the plugin
that owns the irreversible commit, reusing the same code its `proof` verb exposes
(ADR-0044). This module only reports what a plugin is willing to say, for a human or a
conformance harness to read.
"""

from .manifest import Manifest, Target


def walk(names: list[str], manifest: Manifest) -> tuple[Target, ...]:
    """The composition graph, flattened in prove order: every member before its group.

    A group's declared members are always credentials, never another group (schema.nix
    requires every member to already exist among `credentials`), so today this is one level
    of expansion rather than a recursion — but it is written so that a deeper graph, should
    one ever be declared, would walk the same way.
    """
    ordered: list[Target] = []
    seen: set[str] = set()

    def add(target: Target) -> None:
        if target.name in seen:
            return

        if target.kind == "groups":
            for member in target.attributes["members"]:
                add(manifest.resolve(member["name"]))

        ordered.append(target)
        seen.add(target.name)

    for target in manifest.resolve_all(names):
        add(target)

    return tuple(ordered)
