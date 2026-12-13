"""Provisioning one applet: reset from stock and set every declared PIN-like value."""

from collections.abc import Callable
from typing import Any

from ..cards import (
    CardLookupError,
    CardNotFoundError,
    MultipleCardsError,
    decimal_serial,
    openpgp_ident,
)
from . import scope, tool
from .constants import OPENPGP, PIV
from .errors import AmbiguousCard, CardNotFound, Refused

# Well-known factory defaults per applet role, valid only immediately after reset.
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
    scope.check_applet(applet)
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


def _normalized_serial(serial: str | int | None) -> str:
    normalized = decimal_serial(serial)
    if normalized is None:
        raise Refused(f"invalid decimal card serial '{serial}'")
    return normalized


def retry_argv(applet: str, identifier: str, retries: dict) -> list[str]:
    scope.check_applet(applet)
    order = ("user", "reset", "admin") if applet == OPENPGP else ("pin", "puk")
    return tool.ykman_invocation(
        "--device",
        identifier,
        applet,
        "access",
        "set-retries",
        *(str(retries[role]) for role in order),
        *(["--force"] if applet == OPENPGP else []),
    )


def retry_command(applet: str, serial: str, retries: dict) -> list[str]:
    return retry_argv(applet, _normalized_serial(serial), retries)


def require_ykman_present(serial: str) -> str:
    """Verify exactly one YubiKey matching `serial` is visible to `ykman`."""
    wanted = _normalized_serial(serial)
    listing = tool.ykman("list", "--serials")
    serials = [decimal_serial(line.strip()) for line in listing.splitlines()]
    matches = serials.count(wanted)
    if matches == 0:
        raise CardNotFound(f"no ykman device found with serial '{serial}'")
    if matches > 1:
        raise AmbiguousCard(f"multiple ykman devices report serial '{serial}'")
    return wanted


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
    """The --device serial for ykman or the --card ident for oct."""
    if applet == PIV:
        return require_ykman_present(serial)

    if applet == OPENPGP:
        try:
            return openpgp_ident(tool.oct, serial)
        except CardNotFoundError as error:
            raise CardNotFound(str(error)) from error
        except MultipleCardsError as error:
            raise AmbiguousCard(str(error)) from error
        except CardLookupError as error:
            raise Refused(str(error)) from error

    raise Refused(f"'{applet}' has no known device identifier")


def reset_command(applet: str, identifier: str) -> list[str]:
    """The reset argv for one applet, scoped to one device by `identifier`
    (`resolve_identifier`)."""
    if applet == OPENPGP:
        return tool.oct_invocation("system", "factory-reset", "--card", identifier)

    if applet == PIV:
        # `-f`/`--force`: unlike `oct system factory-reset`, `ykman piv reset` prompts interactively.
        return tool.ykman_invocation("--device", identifier, "piv", "reset", "-f")

    raise Refused(f"'{applet}' has no known reset sequence")


def set_command(applet: str, role: str, identifier: str) -> list[str]:
    """Build the argv for one role's set step, scoped to one device by `identifier`."""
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
            "--device",
            identifier,
            "piv",
            "access",
            "change-management-key",
            "--algorithm",
            "AES192",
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
    """The sequence `apply` runs for a rotation: no reset step, using current values."""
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
