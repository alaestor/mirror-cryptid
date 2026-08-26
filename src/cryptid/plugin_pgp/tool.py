"""Running `sq`, and nothing else. Every other module reaches `sq` through here, by
attribute (`tool.sq(...)`, never `from .tool import sq`), so a test that patches
`plugin_pgp.tool.sq` or `plugin_pgp.tool.run` reaches every call site regardless of which
module happens to make it (see `NoExpect`/`ThroughCore` in `test_plugin_pgp.py`)."""

import shlex
import subprocess
from pathlib import Path

from .errors import Refused


def invocation(home: Path, *args: str) -> list[str]:
    """One `sq` argv, with an explicit, ephemeral home — never the implicit default state.

    The danger is not the live ISO, where tool state vanishes at reboot anyway. It is code
    that quietly comes to depend on a cert store during one session and then behaves
    differently on a machine where that store is empty.

    Built rather than run, because `plan` prints these and `apply` executes them, and they
    have to be the same words (ADR-0031).
    """
    return ["sq", "--home", str(home), *args]


def sq(home: Path, *args: str) -> str:
    return run(invocation(home, *args))


def run(argv: list[str]) -> str:
    """Run one built invocation, and hand back what it printed."""
    try:
        completed = subprocess.run(argv, capture_output=True)
    except OSError as error:
        raise Refused(f"sq: {error}") from error

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(argv)} failed: {detail}")

    return completed.stdout.decode(errors="replace")
