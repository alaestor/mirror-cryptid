"""Bind native FIDO enrollment to one declared physical device, before PIN use."""

import re
from pathlib import Path

from . import tool
from .errors import Refused

HIDRAW = Path("/sys/class/hidraw")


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


def usb_serial(path: str) -> str:
    node = (HIDRAW / Path(path).name / "device").resolve(strict=True)
    for parent in (node, *node.parents):
        if (parent / "idVendor").is_file():
            if (parent / "idVendor").read_text().strip().lower() != "1050":
                raise Refused("the only attached authenticator is not a YubiKey")
            return (parent / "serial").read_text().strip()
    raise Refused("the authenticator has no identifiable USB parent")


def pcsc_serial(path: str) -> str:
    # libfido2's pcsc://slotN indexes SCardListReaders, including empty readers.
    # Read that exact reader, without ykman's substring selection or agent killing.
    from ykman.pcsc import ScardSmartCardConnection, ScardYubiKeyDevice, list_readers
    from yubikit.support import read_info

    reader = list_readers()[int(path.removeprefix("pcsc://slot"))]
    device = ScardYubiKeyDevice(reader)
    with ScardSmartCardConnection(reader.createConnection()) as connection:
        return str(read_info(connection, device.pid).serial)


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
        actual = pcsc_serial(path) if path.startswith("pcsc:") else usb_serial(path)
        if actual != serial:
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
