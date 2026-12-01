"""Bind native FIDO enrollment to one declared physical device, before PIN use."""

import re

from ..cards import decimal_serial
from . import tool
from .errors import Refused


def paths() -> list[str]:
    """Use the same libfido2 inventory as OpenSSH, including non-Yubico devices."""
    result = []
    for line in tool.run(["fido2-token", "-L"]).decode().splitlines():
        path, separator, _ = line.partition(": vendor=")
        if not separator or not re.fullmatch(
            r"/dev/hidraw[0-9]+|pcsc://slot[0-9]+", path
        ):
            raise Refused(
                "unrecognized libfido2 device inventory; no enrollment authorized"
            )
        result.append(path)
    return result


def hid_serial(path: str) -> str:
    # YubiKeys need not expose a USB serial descriptor. Read management information
    # over the exact FIDO HID endpoint instead, without PIN use or touch.
    from ykman.hid import list_ctap_devices
    from yubikit.core.fido import FidoConnection
    from yubikit.support import read_info

    devices = [device for device in list_ctap_devices() if device.fingerprint == path]
    if len(devices) != 1:
        raise Refused("the selected FIDO path does not identify exactly one YubiKey")
    device = devices[0]
    with device.open_connection(FidoConnection) as connection:
        serial = read_info(connection, device.pid).serial
    if serial is None:
        raise Refused("the selected FIDO authenticator does not report a serial")
    return str(serial)


def pcsc_serial(path: str) -> str:
    # libfido2's pcsc://slotN indexes SCardListReaders, including empty readers.
    # Read that exact reader, without ykman's substring selection or agent killing.
    from ykman.pcsc import ScardSmartCardConnection, ScardYubiKeyDevice, list_readers
    from yubikit.support import read_info

    reader = list_readers()[int(path.removeprefix("pcsc://slot"))]
    device = ScardYubiKeyDevice(reader)
    with ScardSmartCardConnection(reader.createConnection()) as connection:
        serial = read_info(connection, device.pid).serial
    if serial is None:
        raise Refused("the selected FIDO authenticator does not report a serial")
    return str(serial)


def resolve(serial: str) -> str:
    """Refuse ambiguity before asking for a PIN; never use touch as identification."""
    try:
        attached = paths()
        if len(attached) != 1:
            raise Refused(
                f"expected exactly one attached FIDO authenticator for serial {serial}; "
                f"found {len(attached)}. Disconnect other authenticators before continuing"
            )
        path = attached[0]
        actual = pcsc_serial(path) if path.startswith("pcsc:") else hid_serial(path)
        observed = decimal_serial(actual)
        if observed is None or observed != decimal_serial(serial):
            raise Refused(
                f"attached FIDO authenticator reports serial {actual!r}, not declared {serial!r}"
            )
        return path
    except Refused:
        raise
    except Exception as error:
        raise Refused(
            f"cannot bind the FIDO authenticator to serial {serial}; no enrollment authorized: {error}"
        ) from error
