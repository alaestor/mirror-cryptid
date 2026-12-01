"""Common YubiKey identity handling for core and the bundled plugins."""

import json
from collections.abc import Callable


def decimal_serial(value: str | int | None) -> str | None:
    """YubiKey serials are unsigned ASCII decimal, possibly zero-padded."""
    if value is None:
        return None
    serial = str(value)
    if not serial.isascii() or not serial.isdecimal():
        return None
    return serial.lstrip("0") or "0"


class CardLookupError(Exception):
    """The OpenPGP inventory did not identify exactly one matching card."""


def openpgp_ident(oct: Callable[..., str], serial: str) -> str:
    # oct lists idents, not serials. The serial is the penultimate AID group
    # in its per-card info: RID AID version manufacturer serial RFU.
    wanted = decimal_serial(serial)
    if wanted is None:
        raise CardLookupError(f"invalid decimal card serial '{serial}'")
    listing = json.loads(oct("--output-format", "json", "list", "--idents-only"))
    matches = []
    for ident in listing.get("idents", []):
        info = json.loads(oct("--output-format", "json", "info", "--card", ident))
        groups = str(info.get("application_id", "")).split()
        if len(groups) >= 2 and decimal_serial(groups[-2]) == wanted:
            matches.append(ident)
    if not matches:
        raise CardLookupError(f"no oct card found with serial '{serial}'")
    if len(matches) != 1:
        raise CardLookupError(f"multiple oct cards report serial '{serial}'")
    return matches[0]
