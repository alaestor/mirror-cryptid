"""A secret artifact whose payload is a map of role names to values.

A device secret holds several values at once — an OpenPGP applet's `user` and `admin`
PINs, PIV's `pin`, `puk`, and management key — and the plugin that *mints* them is not the
only plugin that *needs* them: `pgp` moving a subkey to a card wants the admin PIN it
never wrote. Core is the only thing standing between those two, since a plugin reading
another plugin's files is the coupling ADR-0050 rules out, so the payload's shape has to
be core's convention rather than the minting plugin's private business.

The convention is the smallest one that works: `role=value`, one per line. Roles are
opaque strings here — `admin` and `management-key` mean nothing to core, and the applet
vocabulary they come from stays the device plugin's (ADR-0038's precedent). Core's whole
interest is pulling one named value out and handing it to whoever declared `pin:` for it.

This is not the operator-facing file. ADR-0058's per-device materialization is rendered
*from* these by the plugin that owns them, and cryptid never reads that one back.
"""

from pathlib import Path

from . import generations
from .home import Refused

# The payload's filename inside a generation directory. Core reads it, so core names it:
# a device secret written under a name only the device plugin knew would be a secret only
# the device plugin could resolve.
FILE = "secrets.env"

SEPARATOR = "="


def render(values: dict[str, str]) -> str:
    """The payload text for one generation. Sorted, so a rewrite of the same values is
    byte-identical and a diff between generations shows only what actually changed."""
    for role, value in values.items():
        if not role or SEPARATOR in role or "\n" in role:
            raise Refused(f"'{role}' is not a usable role name")

        if "\n" in value:
            raise Refused(
                f"the value for '{role}' spans lines; it cannot be stored here"
            )

    return "".join(f"{role}{SEPARATOR}{values[role]}\n" for role in sorted(values))


def parse(text: str) -> dict[str, str]:
    """Read a payload back. Blank lines and `#` comments are skipped, so a payload edited
    by hand during a recovery reads back the way its author expects."""
    values: dict[str, str] = {}

    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        if SEPARATOR not in stripped:
            raise Refused(
                f"line {number} of the payload is not '{SEPARATOR}'-separated"
            )

        role, _, value = stripped.partition(SEPARATOR)
        values[role.strip()] = value

    return values


def current(artifact: Path) -> dict[str, str] | None:
    """Every role in the artifact's current generation, or `None` if it has none.

    `None` and `{}` are different answers and both are real: nothing minted yet, versus a
    generation that exists and does not hold the role being asked for. The caller decides
    what to do about each, because the two have different remedies.
    """
    generation = generations.current(artifact)

    if generation is None:
        return None

    payload = generation.path / FILE

    if not payload.is_file():
        raise Refused(
            f"{generation.name} holds no {FILE}; it is not a role-keyed secret"
        )

    return parse(payload.read_text())
