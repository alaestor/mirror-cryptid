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

> [!WARNING]
> The argv each role is set through below is this session's best-effort reading of
> `ykman`/`oct`'s CLI, not a reading verified against the pinned binaries -- that
> verification is the task's own open checklist item. Treat every entry in `SET_VALUE` as
> provisional until it has been checked against real hardware and, per ADR-0056, until
> `openpgp access set-retries`'s reported side effect on PINs has been confirmed or ruled
> out.
"""

from typing import Any

from . import tool
from .constants import OPENPGP, PIV
from .errors import Refused

# The reset invocation for each applet -- "provisioning is a wipe" (ADR-0056), so every
# provisioning run starts here regardless of what was there before.
RESET: dict[str, list[str]] = {
    OPENPGP: tool.oct_invocation("admin", "factory-reset"),
    PIV: tool.ykman_invocation("piv", "reset"),
}

# Where each applet takes each PIN-like value it declares, and the environment variable
# the value travels through. The value itself never appears in argv -- `ps` is as much a
# disk as the no-filesystem rule cares about avoiding -- so `plan` and `apply` share the
# exact argv below and differ only in whether an environment is attached to the run
# (docs/tooling.md's "file descriptor or environment variable, the plugin's own choice").
SET_VALUE: dict[str, dict[str, tuple[list[str], str]]] = {
    OPENPGP: {
        "user": (tool.oct_invocation("admin", "change-pin"), "OPENPGP_PIN"),
        "admin": (
            tool.oct_invocation("admin", "change-admin-pin"),
            "OPENPGP_ADMIN_PIN",
        ),
    },
    PIV: {
        "pin": (
            tool.ykman_invocation("piv", "access", "change-pin"),
            "YKMAN_PIV_PIN",
        ),
        "puk": (
            tool.ykman_invocation("piv", "access", "change-puk"),
            "YKMAN_PIV_PUK",
        ),
        "management-key": (
            tool.ykman_invocation("piv", "access", "change-management-key"),
            "YKMAN_PIV_MANAGEMENT_KEY",
        ),
    },
}


def reset_command(applet: str) -> list[str]:
    if applet not in RESET:
        raise Refused(f"'{applet}' has no known reset sequence")

    return list(RESET[applet])


def set_command(applet: str, role: str) -> tuple[list[str], str]:
    """The argv and the environment variable name for one role, unattached to a value."""
    known = SET_VALUE.get(applet, {})

    if role not in known:
        raise Refused(f"'{applet}' has no provisioning step for '{role}'")

    argv, variable = known[role]
    return list(argv), variable


def printable_sequence(applet: str, roles: list[str]) -> list[dict[str, Any]]:
    """The sequence as `plan` prints it, before any producer has run and before any
    value exists to attach to it."""
    sequence = [
        {
            "argv": reset_command(applet),
            "summary": f"reset the {applet} applet to stock",
        }
    ]

    for role in sorted(roles):
        argv, variable = set_command(applet, role)
        sequence.append(
            {
                "argv": argv,
                "summary": f"set '{role}' from the delivered producer (via ${variable})",
            }
        )

    return sequence


def commands(
    applet: str, values: dict[str, str]
) -> list[tuple[list[str], dict[str, str]]]:
    """The sequence `apply` runs: the same argv `printable_sequence` prints, each paired
    with the environment its value actually travels through."""
    sequence = [(reset_command(applet), {})]

    for role in sorted(values):
        argv, variable = set_command(applet, role)
        sequence.append((argv, {variable: values[role]}))

    return sequence
