"""Running `ykman` and `oct`, and nothing else. Every other module reaches them through
here, by attribute (`tool.ykman(...)`, `tool.oct(...)`, never `from .tool import ykman`),
so a test that patches `plugin_yubikey.tool.ykman`/`.oct`/`.run` reaches every call site
regardless of which module happens to make it -- the same convention `plugin_pgp/tool.py`
uses, for the same reason.

docs/tooling.md draws the boundary this module enforces nothing about (that is
`constants.GENERIC_TOOL`'s and `scope.py`'s job): `oct` administers any conformant
OpenPGP card and takes secret material by file or file descriptor; `ykman` is Yubico-only
-- retry counters, transport configuration, PIV/FIDO reset, serial, attestation -- and
takes it the same way. Neither tool gets an explicit, ephemeral home the way `sq` does:
both are smart-card tools with no local keyring state to isolate from.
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


def run(argv: list[str], env: dict[str, str] | None = None) -> str:
    """Run one built invocation, and hand back what it printed.

    `env`, when given, is merged over the process's own environment rather than
    replacing it -- a PIN-like value delivered this way (provision.py) travels
    alongside `$PATH` and everything else the tool needs, not instead of it.
    """
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            env={**os.environ, **env} if env else None,
        )
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    if completed.returncode != 0:
        detail = completed.stderr.decode(errors="replace").strip()
        raise Refused(f"{shlex.join(argv)} failed: {detail}")

    return completed.stdout.decode(errors="replace")
