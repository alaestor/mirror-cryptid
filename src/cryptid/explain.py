"""`explain`: the rule, its inputs, its outputs, and the literal commands it would run.

This is the payoff for ADR-0003. Because a rule resolves rather than decides, the plan for
the state cryptid is looking at collapses to exactly one command sequence, so this never
has to show alternatives or say "depending on". If it ever wants to, a rule has grown a
policy branch and the rule is the bug.

The commands are the plugin's own (ADR-0031). Core asks `plan` for them and renders them;
it does not assemble a command for a tool it knows nothing about, which is the same posture
it takes everywhere else about a plugin's vocabulary.

Touchless, like `verify`, and for the same reason: `explain` is a thing to read, and a
question about what would happen must never be a way of making it happen. It calls
`describe` and `plan`, both of which are defined not to mutate.
"""

from . import plugins
from .home import Home
from .manifest import Manifest, Target


class Unexplainable(Exception):
    """Asked about an operation this credential's plugin does not have."""


def operations(described: dict) -> tuple[str, ...]:
    """The operations a plugin will answer for, from the plugin rather than from core."""
    return tuple(described.get("operations", []))


def explain(
    target: Target, operation: str, manifest: Manifest, home: Home
) -> list[str]:
    """One target, one operation, as lines to print."""
    described = plugins.call("describe", target, manifest, home)
    known = operations(described)

    if operation not in known:
        offered = ", ".join(known) or "nothing yet"
        raise Unexplainable(
            f"'{target.plugin}' cannot explain '{operation}'; it offers {offered}"
        )

    answer = plugins.ask("plan", target, manifest, home)

    lines = [
        f"{target.name}: {operation}",
        f"  declared  {declaration(target)}",
        f"  inputs    {inputs(target, home)}",
        f"  outputs   {outputs(described, target, home)}",
    ]

    if answer.requires:
        needs = ", ".join(entry.describe() for entry in answer.requires)
        lines.append(f"  requires  {needs}")

    for action in answer.actions:
        lines.append(f"  {action.kind}: {action.summary}")

    if not answer.actions:
        lines.append("  nothing to do: the declared state is the observed state")

    commands = answer.commands

    if commands:
        lines.append("")
        lines.append("  the commands this would run:")

        for command in commands:
            if command.summary:
                lines.append(f"    # {command.summary}")
            lines.append(f"    {command.render()}")

    return lines


def declaration(target: Target) -> str:
    """What the schema says, in the schema's own words.

    Undeclared options are left out. The schema fills every option in, so printing them all
    buries the four fields the operator actually wrote in a wall of `None`, and `explain`
    exists to be read.
    """
    # The plugin's own fields arrive nested under `config` (ADR-0037); flattened back in
    # here so the operator reads them beside the shared base rather than as one opaque
    # blob.
    flat = {**target.attributes, **target.attributes.get("config", {})}

    attributes = ", ".join(
        f"{key}={value}"
        for key, value in sorted(flat.items())
        if value not in (None, "", {}, []) and key not in ("type", "meta", "config")
    )

    return f"{target.kind} {target.type} ({attributes})" if attributes else target.type


def inputs(target: Target, home: Home) -> str:
    """What the operation reads. The schema, and whatever already exists under the name."""
    return f"the schema at {home.schema}, and {home.prospective('public', target.type, target.name)}"


def outputs(described: dict, target: Target, home: Home) -> str:
    """Which files land where, from the plugin's own declaration of what it produces."""
    artifacts = described.get("artifacts", {})

    return "; ".join(
        f"{', '.join(names)} in {home.prospective(artifact_class, target.type, target.name)}"
        for artifact_class, names in sorted(artifacts.items())
        if names
    )
