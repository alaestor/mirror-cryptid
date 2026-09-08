"""Running `sq`, and, since card subkeys, `oct` alongside it -- both reached the same way."""

import os
import shlex
import subprocess
from pathlib import Path

from .errors import Refused


def invocation(home: Path, *args: str) -> list[str]:
    """One `sq` argv, with an explicit, ephemeral home — never the implicit default state."""
    return ["sq", "--home", str(home), *args]


def sq(home: Path, *args: str) -> str:
    return run(invocation(home, *args))


def oct_invocation(*args: str) -> list[str]:
    """One `oct` argv. Built rather than run, because `plan` prints these and `apply`."""
    return ["oct", *args]


def oct(*args: str) -> str:
    return run(oct_invocation(*args))


def gpg_invocation(home: Path, *args: str) -> list[str]:
    """One `gpg` argv, with an explicit, ephemeral homedir, for the one job `sq` cannot."""
    return ["gpg", "--homedir", str(home), "--batch", "--yes", "--quiet", *args]


def gpg(home: Path, *args: str) -> str:
    return run(gpg_invocation(home, *args))


def run(argv: list[str]) -> str:
    """Run one built invocation, and hand back what it printed."""
    try:
        completed = subprocess.run(argv, capture_output=True)
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(argv)} failed: {detail}")

    return completed.stdout.decode(errors="replace")


def run_fd_paths(argv: list[str], secrets: dict[str, str]) -> str:
    """Run one invocation whose argv contains a `/proc/self/fd/<n>` placeholder token per
    entry in `secrets` (keyed by that token, e.g. `"{admin}"`) -- `oct`'s own off-argv,
    off-disk mechanism for PIN-like values: each value is written into an anonymous pipe
    just for this call and handed to the child by descriptor. The value never touches a
    disk. Identical to `plugin_yubikey.tool.run_fd_paths`, duplicated rather than shared
    for the reason this module's own docstring gives."""
    substituted = list(argv)
    read_ends: list[int] = []

    try:
        for token, value in secrets.items():
            reader, writer = os.pipe()
            os.write(writer, value.encode())
            os.close(writer)
            os.set_inheritable(reader, True)
            read_ends.append(reader)
            substituted = [
                arg.replace(token, f"/proc/self/fd/{reader}") for arg in substituted
            ]

        try:
            completed = subprocess.run(
                substituted, capture_output=True, pass_fds=read_ends
            )
        except OSError as error:
            raise Refused(f"{substituted[0]}: {error}") from error
    finally:
        for reader in read_ends:
            os.close(reader)

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(substituted)} failed: {detail}")

    return completed.stdout.decode(errors="replace")
