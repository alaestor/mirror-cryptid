"""Running `ssh-keygen`, and nothing else. Every other module reaches this by attribute
(`tool.run(...)`, never `from .tool import run`), so a test that patches
`plugin_ssh.tool.run` reaches every call site regardless of which module makes it."""

import os
import shlex
import subprocess
from contextlib import contextmanager
from typing import Iterator

from .errors import Refused


def ykman_invocation(*args: str) -> list[str]:
    return ["ykman", *args]


def run_stdin(argv: list[str], lines: list[str]) -> bytes:
    return run(argv, stdin="".join(f"{line}\n" for line in lines).encode())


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
    """Hand `ssh-keygen` bytes it insists on being handed a path to, without a file."""
    fds: list[int] = []
    paths: list[str] = []

    try:
        for blob in blobs:
            read, write = os.pipe()
            os.set_inheritable(read, True)
            os.write(write, blob)
            os.close(write)
            fds.append(read)
            paths.append(f"/dev/fd/{read}")

        yield paths, tuple(fds)
    finally:
        for fd in fds:
            os.close(fd)
