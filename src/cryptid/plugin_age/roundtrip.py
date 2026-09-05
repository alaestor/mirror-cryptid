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


def _stanza_label(recipient: str) -> str:
    """`age`'s own two encryption stanza families, told apart the same way
    `selftest.check_age_keygen_postquantum` does: the `age1pq1` prefix versus everything
    else. This is a label for a diagnostic, not a third algorithm this plugin invents."""
    return "post-quantum" if recipient.startswith("age1pq1") else "classic"


def _incompatible_recipients_diagnosis(output: Path) -> str:
    """Name what `age`'s own "incompatible recipients" error leaves opaque: which members
    clash and which stanza label each carries.

    `age -R` refuses outright rather than encrypting a stanza half of a pairing could never
    read (ADR-0046's rule, enforced by the tool, not derived here) -- but its message names
    no recipient, so a mismatched pair surfacing after schema-time drift would otherwise be
    undiagnosable from `proof` alone. The merged file already carries a `# member` comment
    above each recipient (`merged_text`), so this rereads `output` rather than the
    credentials' boxes a second time.
    """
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
) -> tuple[bool, str]:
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
        if "incompatible recipients" in str(error):
            return False, _incompatible_recipients_diagnosis(output)
        return False, str(error)

    for member in members:
        producer = (producers or {}).get(member, member)
        secret = generations.current(secret_artifact(home, producer))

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
