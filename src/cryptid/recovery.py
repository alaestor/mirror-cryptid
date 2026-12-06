"""`RECOVERY.md`: assembled from what the backend and the plugins say, never authored."""

import os
import tempfile
from collections.abc import Sequence

from . import plugins
from .home import Home
from .manifest import Manifest
from .manual import Step
from .vault import Vault

PREAMBLE = """\
This describes how to reach the material in this directory using ordinary tools, by hand,
with nothing but a shell and the passphrase. It is generated from the same definitions
that produced the material, so it says what was actually done rather than what was once
written down.

Paths are absolute and as they were when this was written. If the directory has been moved
or copied elsewhere, substitute the new location throughout.
"""
CONTENTS = "## What is inside\n"
CLOSING = "## Put the container away\n"


def steps(manifest: Manifest, home: Home) -> list[Step]:
    """Capture artifact recovery while the private tree is available."""
    return [
        step
        for target in manifest.declared()
        for step in plugins.steps(target, manifest, home)
    ]


def saved_contents(home: Home) -> str | None:
    """Keep the last artifact snapshot intact when it cannot be refreshed safely."""
    try:
        previous = home.recovery.read_text()
    except FileNotFoundError:
        return None
    _, opening, after = previous.partition(f"\n{CONTENTS}")
    contents, closing, _ = after.rpartition(f"\n{CLOSING}")
    return contents.removeprefix("\n") if opening and closing else None


def render(
    manifest: Manifest,
    home: Home,
    container: Vault,
    artifact_steps: Sequence[Step] | None = None,
    *,
    keep_artifacts: bool = False,
) -> str:
    """The whole document, as text.

    The backend is handed in rather than looked up, because the caller already has the one
    this invocation is operating through and a second instance of it would be a second
    answer to which container is in front of us.
    """
    plan = container.recovery()

    sections = [f"# Recovery\n\n{PREAMBLE}", "## The container\n"]
    sections += [section(step) for step in plan.opening]
    sections.append(CONTENTS)

    if artifact_steps is not None:
        sections += [section(step) for step in artifact_steps]
    else:
        saved = (
            saved_contents(home) if keep_artifacts or not home.vault_is_open else None
        )
        if saved is not None:
            if saved:
                sections.append(saved)
        elif keep_artifacts:
            sections.append(
                "Artifact instructions were unavailable when this vault was closed.\n"
            )
        else:
            sections += [section(step) for step in steps(manifest, home)]

    # `closing` is deliberately last: a plugin above may still need the container open
    # (e.g. importing a secret key out of `private/`), so the backend's own teardown
    sections.append(CLOSING)
    sections += [section(step) for step in plan.closing]

    return "\n".join(sections).rstrip() + "\n"


def section(step: Step) -> str:
    """One step, as Markdown a person can read and a person can copy out of."""
    lines = [f"### {step.title}", ""]

    if step.body:
        lines += [step.body, ""]

    if step.commands:
        lines.append("```sh")

        for command in step.commands:
            if command.summary:
                lines.append(f"# {command.summary}")
            lines.append(command.render())

        lines += ["```", ""]

    return "\n".join(lines)


def write(
    manifest: Manifest,
    home: Home,
    container: Vault,
    artifact_steps: Sequence[Step] | None = None,
    *,
    keep_artifacts: bool = False,
) -> None:
    """Put it beside the container it opens, in the clear, where it survives the vault."""
    home.recovery.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        dir=home.recovery.parent, prefix=f".{home.recovery.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "w") as output:
            output.write(
                render(
                    manifest,
                    home,
                    container,
                    artifact_steps,
                    keep_artifacts=keep_artifacts,
                )
            )
            os.fchmod(output.fileno(), 0o644)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, home.recovery)
        parent = os.open(
            home.recovery.parent,
            os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
