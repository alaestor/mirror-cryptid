"""Proof: the round trips this plugin's `proof` verb rests on. A lone credential's own
identity/recipient pair (`round_trip`), and a group's shared ciphertext against every
member's identity (`round_trip_group`)."""

import secrets as _secrets
from collections.abc import Callable
from pathlib import Path

from .. import generations
from ..home import Home
from . import terminal, tool
from .constants import IDENTITY, PAYLOAD_SIZE
from .errors import Refused
from .scope import secret_artifact


def round_trip(
    identity: Path,
    recipient: str,
    *,
    pin: str | None = None,
    serial: str | None = None,
    on_touch: Callable[[], None] | None = None,
) -> tuple[bool, str]:
    """Encrypt fresh random bytes to `recipient`, decrypt with `identity`, compare."""
    payload = _secrets.token_bytes(PAYLOAD_SIZE)

    try:
        ciphertext = tool.run(["age", "-r", recipient, "-o", "-"], stdin=payload)
        if serial is not None:
            plaintext = terminal.decrypt(
                str(identity), ciphertext, pin, serial, on_touch=on_touch
            )
        else:
            plaintext = tool.run(
                ["age", "-d", "-i", str(identity), "-o", "-"], stdin=ciphertext
            )
    except Refused as error:
        return False, str(error)

    if plaintext != payload:
        return False, "decrypted payload differs from what was encrypted"

    return True, "encrypted and decrypted a fresh random payload with its own identity"


def _stanza_label(recipient: str) -> str:
    """`age`'s own two encryption stanza families, told apart by the recipient's own
    prefix (`age1pq1…` and `age1tagpq1…` versus classic recipients). This is a label for
    a diagnostic, not a third algorithm this plugin invents."""
    if recipient.startswith(("age1pq1", "age1tagpq1")):
        return "post-quantum"
    return "classic"


def _incompatible_recipients_diagnosis(output: Path) -> str:
    """Name what `age`'s own "incompatible recipients" error leaves opaque: which members."""
    labelled: list[str] = []
    lines = output.read_text().splitlines()
    name = None

    for line in lines:
        if line.startswith("# "):
            name = line[2:]
        elif line:
            labelled.append(f"{name or '?'} ({_stanza_label(line)})")

    return "clashing recipients: " + ", ".join(labelled)


def round_trip_group(
    output: Path,
    home: Home,
    members: list[str],
    producers: dict[str, str] | None = None,
    *,
    hardware: dict[str, dict] | None = None,
    before_hardware: Callable[[str], None] | None = None,
    on_touch_member: Callable[[str], None] | None = None,
) -> tuple[bool, str]:
    """Encrypt once to the merged file, decrypt with every member's own identity."""
    payload = _secrets.token_bytes(PAYLOAD_SIZE)

    try:
        ciphertext = tool.run(["age", "-R", str(output), "-o", "-"], stdin=payload)
    except Refused as error:
        if "incompatible recipients" in str(error):
            return False, _incompatible_recipients_diagnosis(output)
        return False, str(error)

    for member in members:
        producer = (producers or {}).get(member, member)
        secret = generations.current(secret_artifact(home, producer))

        if secret is None or not (secret.path / IDENTITY).is_file():
            return False, f"member '{member}' has no identity to decrypt with"

        try:
            options = (hardware or {}).get(member)
            if options:
                if before_hardware is not None:
                    before_hardware(member)
                on_touch = (
                    (lambda member_name=member: on_touch_member(member_name))
                    if on_touch_member is not None
                    else None
                )
                plaintext = terminal.decrypt(
                    str(secret.path / IDENTITY),
                    ciphertext,
                    **options,
                    on_touch=on_touch,
                )
            else:
                plaintext = tool.run(
                    ["age", "-d", "-i", str(secret.path / IDENTITY), "-o", "-"],
                    stdin=ciphertext,
                )
        except Refused as error:
            return False, f"member '{member}' could not decrypt: {error}"

        if plaintext != payload:
            return False, f"member '{member}' decrypted a payload that differs"

    return True, f"encrypted once and decrypted by every member ({len(members)})"
