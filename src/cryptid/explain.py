"""`explain`: the rule, its inputs, its outputs, and the literal commands it would run."""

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

    if "recipe" in described.get("verbs", []):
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
            f"  schema    {home.schema}",
            "  reproducible recipe; independent of whether apply currently needs work",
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

    # Older external plugins can still explain their current plan, but do not claim
    # that a convergence answer is a reproducible recipe.
    answer = plugins.ask("plan", target, manifest, home)
    lines += [
        "  legacy plugin: current plan only, no independent recipe available",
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
