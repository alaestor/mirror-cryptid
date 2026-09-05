"""`RECOVERY.md`: assembled from what the backend and the plugins say, never authored.

ADR-0004's rule is that this file is derived, and derived means it has no prose of its own
worth drifting. What is here is the frame — a title, the ordering, the sentence that says
what the document is — and everything load-bearing comes from the vault backend's
`recovery()` and each plugin's `recover`, which are written where the tools are known.

> **INVARIANT: this file never mentions cryptid.**

Not the command names, not the app, not the schema language. A person reading it has a
shell, a passphrase, and the directory; whether the thing that produced any of it still
exists is not their problem, and the moment the document assumes otherwise it has stopped
being a recovery document (ADR-0017, tooling.md). The one place this bites is that the
frame cannot say "run `cryptid apply` to regenerate", however helpful that would be.

It is regenerated on every state-mutating invocation, which is what keeps it honest without
anyone remembering to. Hand edits made outside cryptid leave it stale until the next such
run — accepted rather than solved, since detecting that would mean detecting the edits
no-lock-in exists to permit (threat-model.md).
"""

import os
import tempfile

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


def render(manifest: Manifest, home: Home, container: Vault) -> str:
    """The whole document, as text.

    The backend is handed in rather than looked up, because the caller already has the one
    this invocation is operating through and a second instance of it would be a second
    answer to which container is in front of us.
    """
    plan = container.recovery()

    sections = [f"# Recovery\n\n{PREAMBLE}", "## The container\n"]
    sections += [section(step) for step in plan.opening]
    sections.append("## What is inside\n")

    for target in manifest.declared():
        sections += [section(step) for step in plugins.steps(target, manifest, home)]

    # `closing` is deliberately last: a plugin above may still need the container open
    # (e.g. importing a secret key out of `private/`), so the backend's own teardown
    # cannot be rendered as part of `## The container` ahead of that.
    sections.append("## Put the container away\n")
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


def write(manifest: Manifest, home: Home, container: Vault) -> None:
    """Put it beside the container it opens, in the clear, where it survives the vault."""
    home.recovery.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        dir=home.recovery.parent, prefix=f".{home.recovery.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "w") as output:
            output.write(render(manifest, home, container))
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, home.recovery)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
