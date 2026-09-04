"""Running `sq`, and, since card subkeys, `oct` alongside it -- both reached the same way,
by attribute (`tool.sq(...)`, `tool.oct(...)`, never `from .tool import sq`), so a test
that patches `plugin_pgp.tool.sq`/`.oct`/`.run` reaches every call site regardless of which
module happens to make it (see `NoExpect`/`ThroughCore` in `test_plugin_pgp.py`). `oct`
takes secret material off-argv by file-descriptor path, the same mechanism
`plugin_yubikey.tool.run_fd_paths` uses and for the same reason
(docs/tooling.md#pin-puk-and-management-key-handling) -- duplicated here rather than
imported, the same way this plugin's own `oct` wrapper is: no plugin reaches into
another's box."""

import os
import shlex
import subprocess
from pathlib import Path

from .errors import Refused


def invocation(home: Path, *args: str) -> list[str]:
    """One `sq` argv, with an explicit, ephemeral home — never the implicit default state.

    The danger is not the live ISO, where tool state vanishes at reboot anyway. It is code
    that quietly comes to depend on a cert store during one session and then behaves
    differently on a machine where that store is empty.

    Built rather than run, because `plan` prints these and `apply` executes them, and they
    have to be the same words (ADR-0031).
    """
    return ["sq", "--home", str(home), *args]


def sq(home: Path, *args: str) -> str:
    return run(invocation(home, *args))


def oct_invocation(*args: str) -> list[str]:
    """One `oct` argv. Built rather than run, because `plan` prints these and `apply`
    executes them, and they have to be the same words (ADR-0031)."""
    return ["oct", *args]


def oct(*args: str) -> str:
    return run(oct_invocation(*args))


def gpg_invocation(home: Path, *args: str) -> list[str]:
    """One `gpg` argv, with an explicit, ephemeral homedir, for the one job `sq` cannot
    do: producing a message a card can actually decrypt.

    `sq` is this plugin's OpenPGP tool everywhere else (docs/tooling.md#replacing-gnupg),
    and this is not a walk-back of that. It is a single, narrow interop fact, found
    empirically against the double: `sq encrypt` picks its container from the recipient's
    own `Features` subpacket, every `sq`-generated certificate advertises `SEIPDv2`, and
    so every `sq encrypt` to one emits a **v6** PKESK -- while `oct decrypt` only ever
    considers **v3** PKESKs (`openpgp-card-tools` 0.11.13's `commands/decrypt.rs`, still
    true on upstream `main`). `--profile rfc4880` does not override this; recipient
    preferences win. `sqop` and `rsop` emit v6 for the same reason. `gpg` is the one
    pinned-able tool that emits v3/SEIPDv1 here, so DEC's round-trip proof -- the only
    place cryptid encrypts *to* a card -- uses it, and nothing else does.

    `--recipient-file` (not `--import` then `--recipient`) keeps this stateless: no
    keyring is written, and no trust model has to be relaxed. The homedir is still
    explicit and ephemeral, for the reason `invocation`'s own docstring gives.
    """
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
