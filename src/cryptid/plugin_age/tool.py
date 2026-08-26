"""Running `age`/`age-keygen`, and nothing else. Every other module reaches this by
attribute (`tool.run(...)`, never `from .tool import run`), so a test that patches
`plugin_age.tool.run` reaches every call site regardless of which module makes it."""

import shlex
import subprocess

from .errors import Refused


def run(argv: list[str], stdin: bytes | None = None) -> bytes:
    """Run one built invocation, and hand back what it printed on stdout."""
    try:
        completed = subprocess.run(argv, input=stdin, capture_output=True)
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(argv)} failed: {detail}")

    return completed.stdout
