"""Running `age`/`age-keygen`, and, since landing on the PIV applet
(plan/09-hardware-credentials/04-age-on-the-piv-applet.md), `ykman` and
`age-plugin-yubikey` alongside them -- all reached the same way, by attribute
(`tool.run(...)`, `tool.ykman(...)`, `tool.age_plugin_yubikey(...)`, never `from .tool
import run`), so a test that patches `plugin_age.tool.run`/`.ykman`/`.age_plugin_yubikey`
reaches every call site regardless of which module makes it -- the same convention
`plugin_pgp/tool.py` and `plugin_yubikey/tool.py` use, for the same reason.

`ykman` takes PIN and management key as a line on stdin when the corresponding flag is
omitted (docs/tooling.md#pin-puk-and-management-key-handling), never by environment
variable or argv -- `run_stdin` below, duplicated from `plugin_yubikey.tool.run_stdin`
rather than imported: no plugin reaches into another's box. `age-plugin-yubikey` itself
takes no secret at all here (`--identity`/`--list`/`--list-all` are read-only PIV queries,
task 04's own note), so it goes through the same plain `run` this module already had.
"""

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
    """One `ykman` argv. Built rather than run, because `plan` prints these and `apply`
    executes them, and they have to be the same words (ADR-0031)."""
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
