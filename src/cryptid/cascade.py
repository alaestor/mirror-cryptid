"""`cascade`: the downstream closure `apply` re-derives alongside what was named
(ADR-0045).

Rotating a group member makes its merged output stale the instant the call returns; naming
only the member and leaving that staleness for someone to notice later would break
`artifact-model.md`'s promise that `apply` "regenerates every derived artifact downstream".
This module computes that closure, `plan`/`apply` print what it added, and `apply` acts on
the wider set — never a query, never a flag, because the edges are already written down in
the schema and the walk is deterministic (ADR-0045).

Only `groups` are walked. `outputs` are declared and `manifest.resolve()` now hands one
back like any other target (plan/09-hardware-credentials/11), but no mechanism plugin
ships yet to actually materialize one, and an output-that-feeds-an-output graph is a
different shape of walk than a group's flat membership — this module's own restriction is
deliberately left alone rather than widened speculatively ahead of the first mechanism
plugin that would exercise it.

`proof.walk` is this graph's opposite direction: it flattens *upstream*, from a group to the
members it names, so a group's own `proof` never has to re-derive what a member's already
established. This module flattens *downstream*, from a named credential to the groups that
include it, so `apply` never leaves a merge stale. Both walk the same declared edges; only
the direction differs.
"""

from .manifest import Manifest, Target


def downstream(start: tuple[Target, ...], manifest: Manifest) -> tuple[Target, ...]:
    """The given targets, plus every group one of them feeds — transitively.

    Takes an already-resolved tuple, not raw name strings: the caller's own expansion
    (an identity fanning out to its credentials, ADR-0039) has to happen first, so that
    what counts as "already named" for the cascade's own print line is the expanded set,
    not the operator's literal words.
    """
    resolved = list(start)
    seen = {target.name for target in resolved}
    changed = True

    while changed:
        changed = False

        for name, group in manifest.data.get("groups", {}).items():
            if name in seen:
                continue

            if any(member["name"] in seen for member in group["members"]):
                resolved.append(manifest.resolve(name))
                seen.add(name)
                changed = True

    return tuple(resolved)
