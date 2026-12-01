"""The OTP applet's status and serial number; no OTP slot programming."""

from .apdu import SW_INS_NOT_SUPPORTED, SW_OK, CommandAPDU, response
from .management import FIRMWARE, SERIAL


class OtpApplet:
    def deselect(self) -> None:
        pass

    def select_response(self) -> bytes:
        # Firmware, programming sequence, and two touch-level flag bytes.
        return bytes(FIRMWARE) + b"\x00\x00\x00"

    def handle(self, apdu: CommandAPDU) -> bytes:
        if apdu.ins == 0x01 and apdu.p1 == 0x10:
            return response(SERIAL, SW_OK)
        return response(b"", SW_INS_NOT_SUPPORTED)
