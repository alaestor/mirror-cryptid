"""Proof: the round trips this plugin's `proof` verb rests on. A lone credential's own
identity/recipient pair (`round_trip`), and a group's shared ciphertext against every
member's identity (`round_trip_group`)."""

import secrets as _secrets
from pathlib import Path

from .. import generations
from ..home import Home
from . import tool
from .constants import IDENTITY, PAYLOAD_SIZE
from .errors import Refused
from .scope import secret_artifact


def round_trip(identity: Path, recipient: str) -> tuple[bool, str]:
    """Encrypt fresh random bytes to `recipient`, decrypt with `identity`, compare.

    The payload is drawn here, held in memory, and never written anywhere: a constant
    payload would make a passing proof forgeable by stale ciphertext lying around
    (docs/plugins.md#where-the-plaintext-goes).
    """
    payload = _secrets.token_bytes(PAYLOAD_SIZE)

    try:
        ciphertext = tool.run(["age", "-r", recipient, "-o", "-"], stdin=payload)
        plaintext = tool.run(
            ["age", "-d", "-i", str(identity), "-o", "-"], stdin=ciphertext
        )
    except Refused as error:
        return False, str(error)

    if plaintext != payload:
        return False, "decrypted payload differs from what was encrypted"

    return True, "encrypted and decrypted a fresh random payload with its own identity"


def round_trip_group(output: Path, home: Home, members: list[str]) -> tuple[bool, str]:
    """Encrypt once to the merged file, decrypt with every member's own identity.

    Meaningful the same way a lone credential's self round trip is: it asks `age` rather
    than re-implementing its stanza-label rules (ADR-0046), and a mismatched pair fails
    here rather than encrypting silently to material half of it cannot read. The payload
    is drawn once and reused for every member's decryption, so this proves one shared
    ciphertext is readable by all of them rather than proving each in isolation.
    """
    payload = _secrets.token_bytes(PAYLOAD_SIZE)

    try:
        ciphertext = tool.run(["age", "-R", str(output), "-o", "-"], stdin=payload)
    except Refused as error:
        return False, str(error)

    for member in members:
        secret = generations.current(secret_artifact(home, member))

        if secret is None or not (secret.path / IDENTITY).is_file():
            return False, f"member '{member}' has no identity to decrypt with"

        try:
            plaintext = tool.run(
                ["age", "-d", "-i", str(secret.path / IDENTITY), "-o", "-"],
                stdin=ciphertext,
            )
        except Refused as error:
            return False, f"member '{member}' could not decrypt: {error}"

        if plaintext != payload:
            return False, f"member '{member}' decrypted a payload that differs"

    return True, f"encrypted once and decrypted by every member ({len(members)})"
