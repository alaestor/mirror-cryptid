"""`proof`: the seventh verb, and the one core never gets to skip."""

from .manifest import Manifest, Target


def walk(names: list[str], manifest: Manifest) -> tuple[Target, ...]:
    """The composition graph, flattened in prove order: every member before its group.

    A group's declared members are always credentials, never another group (schema.nix
    requires every member to already exist among `credentials`), so today this is one level
    of expansion rather than a recursion — but it is written so that a deeper graph, should
    one ever be declared, would walk the same way.
    """
    ordered: list[Target] = []
    seen: set[tuple[str, str]] = set()

    def add(target: Target) -> None:
        identity = target.dispatch_identity
        if identity in seen:
            return

        if target.kind == "groups":
            for member in target.attributes["members"]:
                add(manifest.resolve(member["name"]))

        ordered.append(target)
        seen.add(identity)

    for target in manifest.resolve_all(names):
        add(target)

    return tuple(ordered)
