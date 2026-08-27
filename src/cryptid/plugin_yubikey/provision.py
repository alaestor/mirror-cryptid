"""Provisioning one applet: reset it from stock, then set every PIN-like value it
declares (ADR-0056). `apply` runs this sequence and `plan` prints the same one, from the
functions below, for the reason `mint.py` gives its own version of this docstring.

**The minted secret is persisted before it ever reaches the token.** That ordering lives
in `verbs.py` (`roles.render`, committed, *then* this module's commands run) rather than
here, because persistence is a filesystem operation and this module's whole job is the
tool invocations -- but the caution belongs to the sequence as a whole, and this is where
that sequence is assembled, so it is restated here too: the recoverable failure is a
secret cryptid holds that the token has not accepted; the reverse is unrecoverable, and
the ordering is the only thing preventing it.

Only the initial-provisioning case is built here -- an applet with no device secret yet.
An already-provisioned applet needs the reset-versus-rotation classification the task's
own checklist still lists as open work; `verbs.py` refuses that case explicitly rather
than guessing which one an operator meant.

Every command below is scoped to one physical token by an `identifier` string --
`resolve_identifier` is what turns the schema's `serial` into the identifier the applet's
own tool wants (`ykman`'s is the serial itself; `oct`'s is a card ident that is *not* the
same string, see that function's docstring). A command built without one has no way to
say "this token, not that one," which is the sharp edge this module used to have.

Each command's PIN-like value travels by whichever off-argv, off-disk mechanism its own
tool accepts (docs/tooling.md#pin-puk-and-management-key-handling, verified against the
pinned binaries): `oct` by file-descriptor path (`tool.run_fd_paths`), `ykman` by stdin
line (`tool.run_stdin`). Both mechanisms need the *current* value as well as the new one;
right after `RESET` runs, the current value is `DEFAULTS`' well-known factory default,
never a value this module has any other way to know.
"""

import json
from collections.abc import Callable
from typing import Any

from . import tool
from .constants import OPENPGP, PIV
from .errors import Refused

# The well-known factory-default PIN-like value for each role, valid only immediately
# after `RESET` has just run (`oct pin --help`'s own text for OpenPGP; Yubico's own
# published PIV defaults). Never a real "current" value once any set-step has run against
# a given applet -- the reset-versus-rotation gap `scope.py` does not close yet is what
# keeps this module from ever needing another one.
DEFAULTS: dict[str, dict[str, str]] = {
    OPENPGP: {"user": "123456", "admin": "12345678"},
    PIV: {
        "pin": "123456",
        "puk": "12345678",
        "management-key": "010203040506070801020304050607080102030405060708",
    },
}


def resolve_identifier(applet: str, serial: str) -> str:
    """The device identifier one applet's own tool wants, built from the schema's
    `serial`.

    `ykman`'s `--device` flag takes the serial directly. `oct`'s `--card` flag does not:
    an OpenPGP card's AID embeds manufacturer, version, and serial together, so `oct`
    names each card by its own `ident` string, not by the bare serial
    (`.claude/handoff.md`'s "oct's card-ident" finding). This enumerates every card `oct`
    can see and returns the `ident` of the one whose own reported serial matches --
    **unverified against a live card**, since no `pcscd` was running wherever this
    finding was made; the first thing to confirm once one is available to test against.
    """
    if applet == PIV:
        return serial

    if applet == OPENPGP:
        listing = json.loads(tool.oct("list", "--output-format", "json"))

        for card in listing:
            if card.get("application_id", {}).get("serial") == serial:
                return card["ident"]

        raise Refused(f"no oct card found with serial '{serial}'")

    raise Refused(f"'{applet}' has no known device identifier")


def reset_command(applet: str, identifier: str) -> list[str]:
    """The reset argv for one applet, scoped to one device by `identifier`
    (`resolve_identifier`)."""
    if applet == OPENPGP:
        return tool.oct_invocation("system", "factory-reset", "--card", identifier)

    if applet == PIV:
        return tool.ykman_invocation("--device", identifier, "piv", "reset")

    raise Refused(f"'{applet}' has no known reset sequence")


def set_command(applet: str, role: str, identifier: str) -> list[str]:
    """The argv for one role's set step, scoped to one device by `identifier`. Built
    rather than run, same reason `reset_command` is (ADR-0031): `plan` prints this exact
    sequence, before any value exists to attach to it.

    An `oct` argv carries `{old}`/`{new}` placeholder tokens standing in for a
    `/proc/self/fd/<n>` path `tool.run_fd_paths` substitutes at run time -- unknowable in
    advance, so `plan`'s print shows the token, not a real path. A `ykman` argv carries no
    placeholder at all: its value travels on stdin, never in argv.
    """
    if applet == OPENPGP and role == "user":
        return tool.oct_invocation(
            "pin",
            "--card",
            identifier,
            "set-user",
            "--user-pin-old",
            "{old}",
            "--user-pin-new",
            "{new}",
        )

    if applet == OPENPGP and role == "admin":
        return tool.oct_invocation(
            "pin",
            "--card",
            identifier,
            "set-admin",
            "--admin-pin-old",
            "{old}",
            "--admin-pin-new",
            "{new}",
        )

    if applet == PIV and role == "pin":
        return tool.ykman_invocation(
            "--device", identifier, "piv", "access", "change-pin"
        )

    if applet == PIV and role == "puk":
        return tool.ykman_invocation(
            "--device", identifier, "piv", "access", "change-puk"
        )

    if applet == PIV and role == "management-key":
        return tool.ykman_invocation(
            "--device", identifier, "piv", "access", "change-management-key"
        )

    raise Refused(f"'{applet}' has no provisioning step for '{role}'")


def _default(applet: str, role: str) -> str:
    try:
        return DEFAULTS[applet][role]
    except KeyError:
        raise Refused(f"'{applet}' has no provisioning step for '{role}'") from None


def printable_sequence(
    applet: str, roles: list[str], identifier: str
) -> list[dict[str, Any]]:
    """The sequence as `plan` prints it, before any producer has run and before any
    value exists to attach to it."""
    sequence = [
        {
            "argv": reset_command(applet, identifier),
            "summary": f"reset the {applet} applet on {identifier} to stock",
        }
    ]

    for role in sorted(roles):
        sequence.append(
            {
                "argv": set_command(applet, role, identifier),
                "summary": f"set '{role}' from the delivered producer",
            }
        )

    return sequence


def commands(
    applet: str, identifier: str, values: dict[str, str]
) -> list[Callable[[], str]]:
    """The sequence `apply` runs: a zero-argument step per `printable_sequence` entry,
    already bound to the real values and identifier -- calling each one in order performs
    it."""
    sequence: list[Callable[[], str]] = [
        lambda argv=reset_command(applet, identifier): tool.run(argv)
    ]

    for role in sorted(values):
        sequence.append(_set_step(applet, role, identifier, values[role]))

    return sequence


def _set_step(
    applet: str, role: str, identifier: str, new_value: str
) -> Callable[[], str]:
    old_value = _default(applet, role)
    argv = set_command(applet, role, identifier)

    if applet == OPENPGP:
        return lambda: tool.run_fd_paths(argv, {"{old}": old_value, "{new}": new_value})

    if applet == PIV:
        return lambda: tool.run_stdin(argv, [old_value, new_value])

    raise Refused(f"'{applet}' has no provisioning step for '{role}'")
