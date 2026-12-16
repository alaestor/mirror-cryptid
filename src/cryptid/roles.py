"""A secret artifact whose payload is a map of role names to values."""

import re
from pathlib import Path

from . import generations
from .cards import decimal_serial
from .home import Refused

# The payload's filename inside a generation directory. Core reads it, so core names it:
FILE = "secrets.env"
BINDING = "device.txt"

SEPARATOR = "="
UNSAFE_CHARACTERS = r"\x00-\x1f\x7f-\x9f\u2028\u2029"
UNSAFE = re.compile(f"[{UNSAFE_CHARACTERS}]")


def render(values: dict[str, str]) -> str:
    """The payload text for one generation. Sorted, so a rewrite of the same values is
    byte-identical and a diff between generations shows only what actually changed."""
    for role, value in values.items():
        if not role or role != role.strip() or SEPARATOR in role or UNSAFE.search(role):
            raise Refused(f"{role!r} is not a usable role name")

        if UNSAFE.search(value):
            raise Refused(
                f"the value for '{role}' contains a control character or line separator"
            )

    return "".join(f"{role}{SEPARATOR}{values[role]}\n" for role in sorted(values))


def parse(text: str) -> dict[str, str]:
    """Read a payload back. Blank lines and `#` comments are skipped, so a payload edited
    by hand during a recovery reads back the way its author expects."""
    values: dict[str, str] = {}

    for number, line in enumerate(text.split("\n"), start=1):
        if UNSAFE.search(line):
            raise Refused(
                f"line {number} contains a control character or line separator"
            )
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        if SEPARATOR not in stripped:
            raise Refused(
                f"line {number} of the payload is not '{SEPARATOR}'-separated"
            )

        role, _, value = line.partition(SEPARATOR)
        name = role.strip()
        if not name:
            raise Refused(f"line {number} of the payload has an empty role name")
        if name in values:
            raise Refused(f"line {number} duplicates role '{name}'")
        values[name] = value

    return values


def read(payload: Path) -> dict[str, str]:
    if payload.is_symlink():
        raise Refused(f"{payload} must not be a symlink")
    # Preserve CR bytes for the parser instead of normalizing them to valid separators.
    try:
        raw = payload.read_bytes()
    except OSError as error:
        raise Refused(f"could not read {payload}: {error}") from error
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Refused(f"{payload} is not valid UTF-8: {error}") from error
    return parse(text)


def binding(serial: str | int | None, applet: str) -> str:
    normalized = decimal_serial(serial)
    if normalized is None or not applet:
        raise Refused("device secret requires a serial and applet")
    return f"{normalized}:{applet}\n"


def current(
    artifact: Path, *, serial: str | int | None, applet: str
) -> dict[str, str] | None:
    """Every role in the artifact's current generation, or `None` if it has none.

    `None` and `{}` are different answers and both are real: nothing minted yet, versus a
    generation that exists and does not hold the role being asked for. The caller decides
    what to do about each, because the two have different remedies.
    """
    pending = artifact / ".pending"
    if pending.exists() or pending.is_symlink():
        raise Refused(
            f"pending hardware state at {pending}; do not authenticate until reconciled"
        )
    generation = generations.current(artifact)

    if generation is None:
        return None

    identity = generation.path / BINDING
    try:
        matches = (
            not identity.is_symlink()
            and identity.is_file()
            and identity.read_bytes() == binding(serial, applet).encode()
        )
    except OSError as error:
        raise Refused(f"cannot read device binding at {identity}: {error}") from error
    if not matches:
        raise Refused(
            f"missing or mismatched device binding at {identity}; "
            "verify the original serial and applet before using stored PINs"
        )

    payload = generation.path / FILE

    if payload.is_symlink() or not payload.is_file():
        raise Refused(
            f"{generation.name} holds no {FILE}; it is not a role-keyed secret"
        )

    return read(payload)
