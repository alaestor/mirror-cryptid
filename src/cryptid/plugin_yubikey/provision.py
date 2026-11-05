"""Provisioning one applet: reset it from stock, then set every PIN-like value it."""

import json
from collections.abc import Callable
from typing import Any

from . import tool
from .constants import OPENPGP, PIV
from .errors import Refused

# The well-known factory-default PIN-like value for each role, valid only immediately
DEFAULTS: dict[str, dict[str, str]] = {
    OPENPGP: {"user": "123456", "admin": "12345678"},
    PIV: {
        "pin": "123456",
        "puk": "12345678",
        "management-key": "010203040506070801020304050607080102030405060708",
    },
}


RETRY_POLICY = "retries.json"


def check_retries(applet: str, retries: dict, pins: dict) -> None:
    if not isinstance(retries, dict):
        raise Refused(f"invalid {applet} retries: expected a mapping")
    if not retries:
        return
    expected, maximum, required = {
        OPENPGP: ({"user", "reset", "admin"}, 99, {"user", "admin"}),
        PIV: ({"pin", "puk"}, 255, {"pin", "puk", "management-key"}),
    }[applet]
    if (
        set(retries) != expected
        or not required.issubset(pins)
        or any(type(n) is not int or not 1 <= n <= maximum for n in retries.values())
    ):
        raise Refused(
            f"invalid {applet} retries: supply every retry limit and PIN producer"
        )


def retry_command(applet: str, serial: str, retries: dict) -> list[str]:
    order = ("user", "reset", "admin") if applet == OPENPGP else ("pin", "puk")
    return tool.ykman_invocation(
        "--device",
        serial,
        applet,
        "access",
        "set-retries",
        *(str(retries[role]) for role in order),
        *(["--force"] if applet == OPENPGP else []),
    )


def retry_step(applet: str, serial: str, retries: dict) -> Callable[[], str]:
    argv = retry_command(applet, serial, retries)
    # Only called immediately after the journaled reset. Never pass authentication
    # flags, even for defaults. PIV prompts for management key, then PIN.
    defaults = DEFAULTS[applet]
    values = (
        [defaults["admin"]]
        if applet == OPENPGP
        else [defaults["management-key"], defaults["pin"], "y"]
    )
    return lambda: tool.run_stdin(argv, values)


def printable_retry(applet: str, serial: str, retries: dict) -> dict:
    return {
        "argv": retry_command(applet, serial, retries),
        "summary": "set initial retry limits before replacement PINs; PINs may return to factory defaults",
    }


def retry_summary(retries: dict) -> str:
    if not retries:
        return ""
    return ", set retry limits " + ", ".join(
        f"{role}={limit}" for role, limit in sorted(retries.items())
    )


def resolve_identifier(applet: str, serial: str) -> str:
    """The device identifier one applet's own tool wants, built from the schema's
    `serial`.

    `ykman`'s `--device` flag takes the serial directly. `oct`'s `--card` flag does not:
    an OpenPGP card's AID embeds manufacturer, version, and serial together, so `oct`
    names each card by its own `ident` string, not by the bare serial. `oct list` never
    reports a serial at all -- its JSON is only `{"idents": [...]}`, bare strings -- so
    this asks `oct info` once per ident and reads the serial out of the application ID it
    reports, printed space-separated as `RID AID version manufacturer serial RFU`; the
    serial is the second-to-last group, decimal digits with leading zeroes. Both
    attached YubiKeys report the same digits as `ykman list --serials`, not a hex
    integer. `--output-format` is a flag on `oct`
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

            if (
                len(groups) >= 2
                and groups[-2].isdigit()
                and str(int(groups[-2])) == str(serial)
            ):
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
        return tool.ykman_invocation("--device", identifier, "piv", "reset", "-f")

    raise Refused(f"'{applet}' has no known reset sequence")


def set_command(applet: str, role: str, identifier: str) -> list[str]:
    """The argv for one role's set step, scoped to one device by `identifier`. Built."""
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


def loss_consequence(applet: str, roles: list[str]) -> str:
    """What losing an administrative value would force the operator to destroy."""
    management_role = {OPENPGP: "admin", PIV: "management-key"}.get(applet)
    if management_role not in roles:
        return ""
    return f"; losing '{management_role}' requires a destructive {applet} applet reset"


def printable_rotation_sequence(
    applet: str, roles: list[str], identifier: str
) -> list[dict[str, Any]]:
    """The sequence as `plan` prints it for a rotation: every role set again."""
    return [
        {
            "argv": set_command(applet, role, identifier),
            "summary": (
                f"set '{role}' from the delivered producer"
                + loss_consequence(applet, [role])
            ),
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
    """The sequence `apply` runs for a rotation: no reset step, and every."""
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
