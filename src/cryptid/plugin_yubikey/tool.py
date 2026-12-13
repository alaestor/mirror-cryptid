"""Running `ykman` and `oct` for the YubiKey device plugin."""

import shlex
import subprocess

from .. import _plugin_io, fd_paths
from .errors import Refused


def ykman_invocation(*args: str) -> list[str]:
    """Build one `ykman` argv so `plan` can display what `apply` will run."""
    return ["ykman", *args]


def oct_invocation(*args: str) -> list[str]:
    """Build one `oct` argv so `plan` can display what `apply` will run."""
    return ["oct", *args]


def ykman(*args: str) -> str:
    return run(ykman_invocation(*args))


def oct(*args: str) -> str:
    return run(oct_invocation(*args))


def run(argv: list[str]) -> str:
    """Run one built invocation carrying no secret material, and hand back what it
    printed."""
    try:
        completed = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True)
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    return _finish(argv, completed)


def run_stdin(argv: list[str], lines: list[str]) -> str:
    """Run one invocation, feeding `lines` to it as successive lines on stdin."""

    def runner(command: list[str], payload: bytes) -> str:
        try:
            completed = subprocess.run(command, input=payload, capture_output=True)
        except OSError as error:
            raise Refused(f"{command[0]}: {error}") from error
        return _finish(command, completed)

    return _plugin_io.run_stdin(runner, argv, lines, Refused)


def run_fd_paths(argv: list[str], secrets: dict[str, str]) -> str:
    """Give oct PINs through private file descriptors rather than argv or files."""
    try:
        with fd_paths.substitute(argv, secrets) as (substituted, fds):
            completed = subprocess.run(
                substituted,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                pass_fds=fds,
            )
    except OSError as error:
        raise Refused(
            _plugin_io.redact_secrets(f"{argv[0]}: {error}", tuple(secrets.values()))
        ) from error

    try:
        return _finish(substituted, completed)
    except Refused as error:
        raise Refused(
            _plugin_io.redact_secrets(str(error), tuple(secrets.values()))
        ) from error


def _finish(argv: list[str], completed: subprocess.CompletedProcess[bytes]) -> str:
    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(argv)} failed: {detail}")

    return completed.stdout.decode(errors="replace")
