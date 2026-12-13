"""Running `age`, `age-keygen`, `ykman`, and `age-plugin-yubikey`."""

import os
import shlex
import subprocess

from .. import _plugin_io
from .errors import Refused

_ENGLISH_LOCALE = {
    "LC_ALL": "C.UTF-8",
    "LANG": "C.UTF-8",
    "LANGUAGE": "en_US",
}


def run(argv: list[str], stdin: bytes | None = None) -> bytes:
    """Run one built invocation, and hand back what it printed on stdout."""
    try:
        completed = subprocess.run(
            argv,
            input=stdin,
            capture_output=True,
            env={**os.environ, **_ENGLISH_LOCALE},
        )
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(argv)} failed: {detail}")

    return completed.stdout


def ykman_invocation(*args: str) -> list[str]:
    """Build one `ykman` argv so `plan` prints the same command `apply` executes."""
    return ["ykman", *args]


def ykman(*args: str) -> bytes:
    return run(ykman_invocation(*args))


def run_stdin(argv: list[str], lines: list[str]) -> bytes:
    """Run one invocation, feeding `lines` to it as successive lines on stdin.

    `ykman`'s prompt helper reads one line per prompt from non-interactive stdin in
    prompt order; `_plugin_io.run_stdin` rejects embedded newlines/NULs and redacts
    secret lines from any failure diagnostic.
    """
    return _plugin_io.run_stdin(
        lambda command, payload: run(command, stdin=payload), argv, lines, Refused
    )


def age_plugin_yubikey_invocation(*args: str) -> list[str]:
    """One `age-plugin-yubikey` argv, for the same reason `ykman_invocation` is built
    rather than run."""
    return ["age-plugin-yubikey", *args]


def age_plugin_yubikey(*args: str) -> bytes:
    return run(age_plugin_yubikey_invocation(*args))
