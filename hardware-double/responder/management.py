"""Read-only device information shared by the simulated YubiKey applets."""

from .apdu import SW_INS_NOT_SUPPORTED, SW_OK, CommandAPDU, response, tlv

# A 5.4-series card supports AES management keys while retaining the 3DES default.
FIRMWARE = (5, 4, 3)
SERIAL = (12345678).to_bytes(4, "big")
CAPABILITIES = (0x219).to_bytes(2, "big")  # OTP, OpenPGP, PIV, FIDO2


class ManagementApplet:
    def deselect(self) -> None:
        pass

    def select_response(self) -> bytes:
        return ".".join(map(str, FIRMWARE)).encode("ascii")

    def handle(self, apdu: CommandAPDU) -> bytes:
        if (apdu.cla, apdu.ins, apdu.p1, apdu.p2, apdu.data) != (0, 0x1D, 0, 0, b""):
            return response(b"", SW_INS_NOT_SUPPORTED)
        info = (
            tlv(0x01, CAPABILITIES)
            + tlv(0x02, SERIAL)
            + tlv(0x03, CAPABILITIES)
            + tlv(0x04, b"\x01")
            + tlv(0x05, bytes(FIRMWARE))
        )
        return response(bytes([len(info)]) + info, SW_OK)
