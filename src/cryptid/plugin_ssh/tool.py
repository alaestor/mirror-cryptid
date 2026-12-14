"""Subprocess helpers for the SSH plugin (`ssh-keygen` and `ykman`).

Every other module reaches this by attribute (`tool.run(...)`), so tests patching
`plugin_ssh.tool.run` intercept every call site."""

import os
import shlex
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .. import fd_paths
from .errors import Refused


def check_fido_askpass() -> None:
    """Refuse non-interactive FIDO2 operations unless SSH_ASKPASS is configured."""
    if sys.stdin.isatty():
        return
    askpass = os.environ.get("SSH_ASKPASS", "")
    require = os.environ.get("SSH_ASKPASS_REQUIRE", "")
    display = os.environ.get("DISPLAY", "")
    if not askpass:
        raise Refused(
            "non-interactive FIDO2 operation requires SSH_ASKPASS "
            "(for example helpers/fido-askpass.sh with SSH_ASKPASS_REQUIRE=force)"
        )
    path = Path(askpass)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise Refused(
            f"SSH_ASKPASS points to '{askpass}', which is not an executable file"
        )
    if require != "force" and not display:
        raise Refused(
            "non-interactive FIDO2 operation with SSH_ASKPASS requires "
            "SSH_ASKPASS_REQUIRE=force (or a non-empty DISPLAY)"
        )


def run(
    argv: list[str], stdin: bytes | None = None, pass_fds: tuple[int, ...] = ()
) -> bytes:
    """Run one built invocation, and hand back what it printed on stdout."""
    try:
        completed = subprocess.run(
            argv, input=stdin, capture_output=True, pass_fds=pass_fds
        )
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(argv)} failed: {detail}")

    return completed.stdout


@contextmanager
def as_paths(*blobs: bytes) -> Iterator[tuple[list[str], tuple[int, ...]]]:
    try:
        with fd_paths.paths(*blobs) as prepared:
            yield prepared
    except OSError as error:
        raise Refused(f"could not supply proof inputs: {error}") from error
