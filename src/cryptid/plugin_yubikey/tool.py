"""Running `ykman` and `oct`, and nothing else. Every other module reaches them through."""

import shlex
import subprocess

from .. import fd_paths
from .errors import Refused


def ykman_invocation(*args: str) -> list[str]:
    """One `ykman` argv. Built rather than run, because `plan` prints these and `apply`."""
    return ["ykman", *args]


def oct_invocation(*args: str) -> list[str]:
    """One `oct` argv, for the same reason `ykman_invocation` is built rather than run."""
    return ["oct", *args]


def ykman(*args: str) -> str:
    return run(ykman_invocation(*args))


def oct(*args: str) -> str:
    return run(oct_invocation(*args))


def run(argv: list[str]) -> str:
    """Run one built invocation carrying no secret material, and hand back what it
    printed."""
    try:
        completed = subprocess.run(argv, capture_output=True)
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    return _finish(argv, completed)


def run_stdin(argv: list[str], lines: list[str]) -> str:
    """Run one invocation, feeding `lines` to it as successive lines on stdin -- `ykman`'s."""
    payload = "".join(f"{line}\n" for line in lines).encode()

    try:
        completed = subprocess.run(argv, input=payload, capture_output=True)
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    return _finish(argv, completed)


def run_fd_paths(argv: list[str], secrets: dict[str, str]) -> str:
    """Give oct PINs through anonymous pipes rather than argv or files."""
    try:
        with fd_paths.substitute(argv, secrets) as (substituted, fds):
            completed = subprocess.run(substituted, capture_output=True, pass_fds=fds)
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    return _finish(substituted, completed)


def _finish(argv: list[str], completed: subprocess.CompletedProcess[bytes]) -> str:
    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(argv)} failed: {detail}")

    return completed.stdout.decode(errors="replace")
