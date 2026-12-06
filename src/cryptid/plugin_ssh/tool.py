"""Subprocess helpers for the SSH plugin (`ssh-keygen` and `ykman`).

Every other module reaches this by attribute (`tool.run(...)`), so tests patching
`plugin_ssh.tool.run` intercept every call site."""

import shlex
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager

from .. import _plugin_io, fd_paths
from .errors import Refused


def ykman_invocation(*args: str) -> list[str]:
    return ["ykman", *args]


def run_stdin(argv: list[str], lines: list[str]) -> bytes:
    return _plugin_io.run_stdin(
        lambda cmd, payload: run(cmd, stdin=payload), argv, lines, Refused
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
