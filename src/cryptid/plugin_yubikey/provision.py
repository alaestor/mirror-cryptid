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

Both cases ADR-0056 names are built here: the never-provisioned applet (`commands`,
`printable_sequence` -- reset, then set every role from its factory default) and a
rotation of an already-provisioned applet whose declared role set has not changed
(`rotation_commands`, `printable_rotation_sequence` -- no reset, every role set again from
the value actually in force). `verbs.py` is what tells the two apart, by comparing the
declared role set against what is on file (ADR-0056 draws no line finer than that: policy
fields it never learns the shape of are not its business to diff).

Every command below is scoped to one physical token by an `identifier` string --
`resolve_identifier` is what turns the schema's `serial` into the identifier the applet's
own tool wants (`ykman`'s is the serial itself; `oct`'s is a card ident that is *not* the
same string, see that function's docstring). A command built without one has no way to
say "this token, not that one," which is the sharp edge this module used to have.

`resolve_identifier`'s own OpenPGP path was verified against a live card and fixed to
match what it actually reports; see that function's own docstring for the detail.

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
    names each card by its own `ident` string, not by the bare serial. `oct list` never
    reports a serial at all -- its JSON is only `{"idents": [...]}`, bare strings -- so
    this asks `oct info` once per ident and reads the serial out of the application ID it
    reports, printed space-separated as `RID AID version manufacturer serial RFU`; the
    serial is the second-to-last group, as hex. `--output-format` is a flag on `oct`
    itself, before the subcommand (`oct --output-format json list`), not one `list`/
    `info` accept on their own -- both confirmed against `openpgp-card-tools`' own
    source, and against a live card (the hardware double), rather than `--help`, which
    left the flag's placement genuinely ambiguous. `plugin_pgp.landing.resolve_identifier`
    carries the same fix, written independently and confirmed to agree with it.
    """
    if applet == PIV:
        return serial

    if applet == OPENPGP:
        listing = json.loads(
            tool.oct("--output-format", "json", "list", "--idents-only")
        )

        for ident in listing.get("idents", []):
            info = json.loads(
                tool.oct("--output-format", "json", "info", "--card", ident)
            )
            groups = str(info.get("application_id", "")).split()

            if len(groups) >= 2 and str(int(groups[-2], 16)) == str(serial):
                return ident

        raise Refused(f"no oct card found with serial '{serial}'")

    raise Refused(f"'{applet}' has no known device identifier")


def reset_command(applet: str, identifier: str) -> list[str]:
    """The reset argv for one applet, scoped to one device by `identifier`
    (`resolve_identifier`)."""
    if applet == OPENPGP:
        return tool.oct_invocation("system", "factory-reset", "--card", identifier)

    if applet == PIV:
        # `-f`/`--force`: unlike `oct system factory-reset`, `ykman piv reset` prompts
        # for an interactive "Proceed? [y/N]" confirmation without it -- something no
        # PIN-like value this module delivers answers, so an unforced reset would hang
        # (a real token) or consume the next role's own PIN-like value as a stray answer
        # instead (the hardware double, confirmed empirically), not skip the prompt.
        return tool.ykman_invocation("--device", identifier, "piv", "reset", "-f")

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
    """The sequence as `plan` prints it for the never-provisioned case: a reset, then
    every role set from its factory default -- before any producer has run and before
    any value exists to attach to it."""
    sequence = [
        {
            "argv": reset_command(applet, identifier),
            "summary": f"reset the {applet} applet on {identifier} to stock",
        }
    ]
    sequence += printable_rotation_sequence(applet, roles, identifier)
    return sequence


def printable_rotation_sequence(
    applet: str, roles: list[str], identifier: str
) -> list[dict[str, Any]]:
    """The sequence as `plan` prints it for a rotation (ADR-0056): every role set again,
    with no reset step -- applet contents untouched, only the PIN-like values change."""
    return [
        {
            "argv": set_command(applet, role, identifier),
            "summary": f"set '{role}' from the delivered producer",
        }
        for role in sorted(roles)
    ]


def commands(
    applet: str, identifier: str, values: dict[str, str]
) -> list[Callable[[], str]]:
    """The sequence `apply` runs for the never-provisioned case: a zero-argument step per
    `printable_sequence` entry, already bound to the real values and identifier -- calling
    each one in order performs it. Every role's "old" value is its factory default
    (`DEFAULTS`), valid because the reset step just ran."""
    sequence: list[Callable[[], str]] = [
        lambda argv=reset_command(applet, identifier): tool.run(argv)
    ]

    for role in sorted(values):
        sequence.append(
            _set_step(applet, role, identifier, _default(applet, role), values[role])
        )

    return sequence


def rotation_commands(
    applet: str,
    identifier: str,
    current_values: dict[str, str],
    new_values: dict[str, str],
) -> list[Callable[[], str]]:
    """The sequence `apply` runs for a rotation (ADR-0056): no reset step, and every
    role's "old" value is the value actually in force (`current_values`, a `pin:`
    requirement's delivered value) rather than a factory default -- the applet was never
    wiped, so the default is not what is on it."""
    return [
        _set_step(applet, role, identifier, current_values[role], new_values[role])
        for role in sorted(new_values)
    ]


def _set_step(
    applet: str, role: str, identifier: str, old_value: str, new_value: str
) -> Callable[[], str]:
    argv = set_command(applet, role, identifier)

    if applet == OPENPGP:
        return lambda: tool.run_fd_paths(argv, {"{old}": old_value, "{new}": new_value})

    if applet == PIV:
        return lambda: tool.run_stdin(argv, [old_value, new_value])

    raise Refused(f"'{applet}' has no provisioning step for '{role}'")
