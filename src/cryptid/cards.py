"""Common YubiKey identity handling for core and the bundled plugins."""

import json
from collections.abc import Callable
from typing import Any

# Pinned `oct --output-format json` schema version checked by `selftest`.
OCT_OUTPUT_VERSION = "0.11.0"


def decimal_serial(value: str | int | None) -> str | None:
    """YubiKey serials are unsigned ASCII decimal, possibly zero-padded."""
    if value is None:
        return None
    serial = str(value)
    if not serial.isascii() or not serial.isdecimal():
        return None
    return serial.lstrip("0") or "0"


def decode_piv_management_key(management_key: str, refused: type[Exception]) -> bytes:
    """Decode a hex-encoded PIV management key, translating format errors."""
    try:
        return bytes.fromhex(management_key)
    except ValueError as error:
        raise refused(f"invalid PIV management key hex: {error}") from error


def connect_yubikey(serial: str, refused: type[Exception]) -> Any:
    """Locate the single connected YubiKey carrying `serial` over CCID."""
    from ykman.device import list_all_devices
    from yubikit.core.smartcard import SmartCardConnection

    wanted = decimal_serial(serial)
    if wanted is None:
        raise refused(f"invalid YubiKey serial '{serial}'")
    try:
        devices = list_all_devices((SmartCardConnection,))
    except piv_errors() as error:
        raise refused(f"failed to list connected YubiKeys: {error}") from error
    matches = [
        device for device, info in devices if decimal_serial(info.serial) == wanted
    ]
    if len(matches) != 1:
        raise refused(
            f"expected one connected YubiKey with serial {serial}; found {len(matches)}"
        )
    return matches[0]


def piv_errors() -> tuple[type[Exception], ...]:
    """Exception classes raised by `ykman`/`yubikit`/`pyscard` PIV operations."""
    from smartcard.Exceptions import SmartcardException
    from yubikit.core import CommandError, InvalidPinError, NotSupportedError
    from yubikit.core.smartcard import ApduError

    return (
        ApduError,
        CommandError,
        InvalidPinError,
        NotSupportedError,
        SmartcardException,
        OSError,
        ValueError,
        RuntimeError,
    )


class CardLookupError(Exception):
    """The OpenPGP inventory did not identify exactly one matching card."""


class CardNotFoundError(CardLookupError):
    """No OpenPGP card matched the declared serial."""


class MultipleCardsError(CardLookupError):
    """More than one OpenPGP card reported the declared serial."""


def openpgp_ident(oct: Callable[..., str], serial: str) -> str:
    # oct lists idents, not serials. The serial is the penultimate AID group
    # in its per-card info: RID AID version manufacturer serial RFU.
    wanted = decimal_serial(serial)
    if wanted is None:
        raise CardLookupError(f"invalid decimal card serial '{serial}'")
    try:
        listing = json.loads(
            oct(
                "--output-format",
                "json",
                "--output-version",
                OCT_OUTPUT_VERSION,
                "list",
                "--idents-only",
            )
        )
    except (json.JSONDecodeError, TypeError) as error:
        raise CardLookupError(f"unreadable oct card listing: {error}") from error
    if not isinstance(listing, dict) or not isinstance(listing.get("idents", []), list):
        raise CardLookupError("unreadable oct card listing: expected JSON object")
    matches = []
    unreadable: list[str] = []
    for ident in listing.get("idents", []):
        if not isinstance(ident, str):
            continue
        try:
            info = json.loads(
                oct(
                    "--output-format",
                    "json",
                    "--output-version",
                    OCT_OUTPUT_VERSION,
                    "info",
                    "--card",
                    ident,
                )
            )
        except Exception as error:
            unreadable.append(f"{ident}: {error}")
            continue
        if not isinstance(info, dict):
            continue
        groups = str(info.get("application_id", "")).split()
        if len(groups) >= 2 and decimal_serial(groups[-2]) == wanted:
            matches.append(ident)
    if not matches:
        if unreadable:
            raise CardLookupError(
                f"no readable oct card matched serial '{serial}' "
                f"(unreadable: {'; '.join(unreadable)})"
            )
        raise CardNotFoundError(f"no oct card found with serial '{serial}'")
    if len(matches) != 1:
        raise MultipleCardsError(f"multiple oct cards report serial '{serial}'")
    return matches[0]


def piv_slot_has_key(session: Any, slot: int, refused: type[Exception]) -> bool:
    """True for a key, False only for an empty slot. Refuse orphan certificates."""
    from yubikit.piv import OBJECT_ID
    from yubikit.core.smartcard import SW, ApduError

    try:
        session.get_slot_metadata(slot)
    except ApduError as error:
        if error.sw != SW.REFERENCE_DATA_NOT_FOUND:
            raise
    else:
        return True

    if piv_object(session, OBJECT_ID.from_slot(slot)) is not None:
        raise refused(
            f"PIV slot {slot:02x} already holds certificate data; refusing to overwrite"
        )
    return False


def piv_object(session: Any, object_id: int) -> bytes | None:
    """Distinguish absent data from unreadable or present-but-empty data."""
    from yubikit.core.smartcard import SW, ApduError

    try:
        data = session.get_object(object_id)
    except ApduError as error:
        if error.sw == SW.FILE_NOT_FOUND:
            return None
        raise
    if not isinstance(data, bytes):
        raise ValueError("invalid PIV object response")
    return data


def piv_policy_mismatches(
    declared: dict[str, Any], observed: dict[str, Any]
) -> tuple[str, ...]:
    """Compare native policy names; missing evidence never establishes a match."""
    return tuple(
        key
        for key in ("pin_policy", "touch_policy")
        if not isinstance(actual := observed.get(key), str)
        or actual.lower() != declared[key]
    )
