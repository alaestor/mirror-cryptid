"""`explain`: the rule, its inputs, its outputs, and its offline recipe."""

from . import plugins
from .home import Home
from .manifest import Manifest, Target
from .manual import Step


class Unexplainable(Exception):
    """Asked about an operation this credential's plugin does not have."""


def operations(described: dict) -> tuple[str, ...]:
    """The operations a plugin will answer for, from the plugin rather than from core."""
    return tuple(described.get("operations", []))


def explain(
    target: Target, operation: str, manifest: Manifest, home: Home
) -> list[str]:
    """One target, one operation, as lines to print."""
    described = plugins.described(target.plugin, home)
    known = operations(described)

    if operation not in known:
        offered = ", ".join(known) or "nothing yet"
        raise Unexplainable(
            f"'{target.plugin}' cannot explain '{operation}'; it offers {offered}"
        )

    lines = [
        f"{target.name}: {operation}",
        f"  declared  {declaration(target)}",
    ]

    if "recipe" not in described.get("verbs", []):
        raise Unexplainable(f"'{target.plugin}' does not implement 'recipe'")

    answered = plugins.call("recipe", target, manifest, home, operation=operation)
    try:
        steps = tuple(Step.parse(entry) for entry in answered["steps"])
    except (KeyError, TypeError, ValueError) as error:
        raise plugins.PluginError(
            f"invalid recipe for {target.name}: {error}"
        ) from error
    if not steps:
        raise plugins.PluginError(f"{target.name} returned an empty recipe")
    lines += [
        f"  schema    {home.schema_file}",
        "  offline recipe, not an execution transcript; independent of whether apply currently needs work",
    ]
    for step in steps:
        lines += ["", f"  {step.title}"]
        if step.body:
            lines.append(f"    {step.body}")
        for command in step.commands:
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
    flat = {**target.attributes, **target.attributes.get("config", {})}

    attributes = ", ".join(
        f"{key}={value}"
        for key, value in sorted(flat.items())
        if value not in (None, "", {}, []) and key not in ("type", "meta", "config")
    )

    return f"{target.kind} {target.type} ({attributes})" if attributes else target.type
