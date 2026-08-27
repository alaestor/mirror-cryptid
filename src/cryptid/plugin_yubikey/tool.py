"""Running `ykman` and `oct`, and nothing else. Every other module reaches them through
here, by attribute (`tool.ykman(...)`, `tool.oct(...)`, never `from .tool import ykman`),
so a test that patches `plugin_yubikey.tool.ykman`/`.oct`/`.run` reaches every call site
regardless of which module happens to make it -- the same convention `plugin_pgp/tool.py`
uses, for the same reason.

docs/tooling.md draws the boundary this module enforces nothing about (that is
`constants.GENERIC_TOOL`'s and `scope.py`'s job): `oct` administers any conformant
OpenPGP card; `ykman` is Yubico-only -- retry counters, transport configuration,
PIV/FIDO reset, serial, attestation. Neither takes secret material the same way, and
neither takes it by environment variable (docs/tooling.md#pin-puk-and-management-key-
handling, verified against the pinned binaries, not assumed from either tool's prose):
`oct` takes a file path per secret value (`run_fd_paths` below hands it
`/proc/self/fd/<n>`), `ykman` takes it as a line on stdin when the corresponding flag is
omitted (`run_stdin` below). Neither tool gets an explicit, ephemeral home the way `sq`
does: both are smart-card tools with no local keyring state to isolate from.
"""

import os
import shlex
import subprocess

from .errors import Refused


def ykman_invocation(*args: str) -> list[str]:
    """One `ykman` argv. Built rather than run, because `plan` prints these and `apply`
    executes them, and they have to be the same words (ADR-0031)."""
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
    """Run one invocation, feeding `lines` to it as successive lines on stdin -- `ykman`'s
    own off-argv, off-disk mechanism when the corresponding flag is omitted
    (docs/tooling.md#pin-puk-and-management-key-handling): its prompt helper reads exactly
    one line per prompt from a non-interactive stdin, in prompt order, so `lines` must
    already be in that order."""
    payload = "".join(f"{line}\n" for line in lines).encode()

    try:
        completed = subprocess.run(argv, input=payload, capture_output=True)
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    return _finish(argv, completed)


def run_fd_paths(argv: list[str], secrets: dict[str, str]) -> str:
    """Run one invocation whose argv contains a `/proc/self/fd/<n>` placeholder token per
    entry in `secrets` (keyed by that token, e.g. `"{old}"`) -- `oct`'s own off-argv,
    off-disk mechanism: each value is written into an anonymous pipe just for this call
    and handed to the child by descriptor, substituted into the path argument its
    `--*-pin-old`/`--*-pin-new` flags take. The value never touches a disk."""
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

    return _finish(substituted, completed)


def _finish(argv: list[str], completed: subprocess.CompletedProcess[bytes]) -> str:
    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(argv)} failed: {detail}")

    return completed.stdout.decode(errors="replace")
