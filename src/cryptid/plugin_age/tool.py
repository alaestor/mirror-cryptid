"""Running `age`/`age-keygen`, and, since landing on the PIV applet."""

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


def ykman_invocation(*args: str) -> list[str]:
    """One `ykman` argv. Built rather than run, because `plan` prints these and `apply`."""
    return ["ykman", *args]


def ykman(*args: str) -> bytes:
    return run(ykman_invocation(*args))


def run_stdin(argv: list[str], lines: list[str]) -> bytes:
    """Run one invocation, feeding `lines` to it as successive lines on stdin -- `ykman`'s
    own off-argv, off-disk mechanism when the corresponding flag is omitted: its prompt
    helper reads exactly one line per prompt from a non-interactive stdin, in prompt
    order, so `lines` must already be in that order (identical to
    `plugin_yubikey.tool.run_stdin`, duplicated for the reason this module's own docstring
    gives)."""
    payload = "".join(f"{line}\n" for line in lines).encode()
    return run(argv, stdin=payload)


def age_plugin_yubikey_invocation(*args: str) -> list[str]:
    """One `age-plugin-yubikey` argv, for the same reason `ykman_invocation` is built
    rather than run."""
    return ["age-plugin-yubikey", *args]


def age_plugin_yubikey(*args: str) -> bytes:
    return run(age_plugin_yubikey_invocation(*args))
