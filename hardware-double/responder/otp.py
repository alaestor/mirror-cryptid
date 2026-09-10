"""A minimal YubiOTP applet double: just enough of the RID `A0 00 00 05 27 20 01`
application for `ykman`'s own device-info fallback
(`yubikit.support._read_info_ccid`/`YubiOtpSession`) to succeed, since this double's
Management applet (`A0 00 00 05 27 47 11 17`, see `client.py`'s AID table) is left
unimplemented -- its SELECT answers '6A 82' like any other unregistered AID, which
`yubikit`'s own `SmartCardProtocol.select` maps to `ApplicationNotAvailableError`, and
`read_info` falls back to this applet's serial rather than raising. No OTP slot
programming or challenge-response is modelled; nothing in this double drives it.

Unlike `OpenPGPApplet`/`PIVApplet`, SELECT itself is this applet's one meaningful
response: `YubiOtpSession.__init__` reads its session state (firmware version, a
programming-sequence byte, two touch-level flag bytes -- six bytes total, per
`yubikit.yubiotp.YubiOtpSession`) directly out of the SELECT reply, not a follow-up
command. `client.py`'s `Card` special-cases that; this module only supplies the bytes.
The one command this applet does answer post-SELECT is `INS_CONFIG` (`01`) naming the
`DEVICE_SERIAL` config slot (`10`) -- `YubiOtpSession.get_serial()`'s own request shape,
confirmed against `yubikit/yubiotp.py` directly, not against `ykman --help`.
"""

from __future__ import annotations

from dataclasses import dataclass

from .apdu import SW_INS_NOT_SUPPORTED, SW_OK, CommandAPDU, response

INS_CONFIG = 0x01
INS_READ_CONFIG = 0x1D
_SLOT_DEVICE_SERIAL = 0x10

# The same firmware version PIV's own `_REPORTED_VERSION` (`piv.py`) claims, so a real
# tool reading both applets' versions off one simulated card doesn't see two different
# figures for what is meant to be a single device.
_VERSION = bytes([4, 3, 0])
_PROG_SEQ = bytes([0x00])
_TOUCH_LEVEL = bytes([0x00, 0x00])

# A fixed serial, matching the convention already used for this double's other
# stand-in identifiers (`tests/schema/milestone/protocol-v0.1.0.nix`'s own `serial`).
_SERIAL = (12345678).to_bytes(4, "big")

# YK4's ManagementSession falls back to the OTP applet when the Management
# applet is absent, then sends READ CONFIG (`1D`) to obtain DeviceInfo.
_CAPABILITIES = (0x219).to_bytes(2, "big")
_DEVICE_INFO_TLVS = (
    b"\x01\x02"
    + _CAPABILITIES
    + b"\x02\x04"
    + _SERIAL
    + b"\x04\x01\x01"
    + b"\x05\x03"
    + _VERSION
)
_DEVICE_INFO = bytes([len(_DEVICE_INFO_TLVS)]) + _DEVICE_INFO_TLVS


@dataclass
class OtpApplet:
    """No session or persistent state at all -- unlike `OpenPGPApplet`/`PIVApplet`,
    nothing this applet implements can change what it answers."""

    def deselect(self) -> None:
        """Present only for interface parity with the other two applets (`Card.reset()`
        calls it on every one it holds, unconditionally); there is no session state
        here to clear."""
        return None

    def select_response(self) -> bytes:
        """What SELECT itself must return for this AID -- see the module docstring for
        why this applet, uniquely among the three, answers something other than an
        empty body on SELECT."""
        return _VERSION + _PROG_SEQ + _TOUCH_LEVEL

    def handle(self, apdu: CommandAPDU) -> bytes:
        if apdu.ins == INS_CONFIG and apdu.p1 == _SLOT_DEVICE_SERIAL:
            return response(_SERIAL, SW_OK)
        if apdu.ins == INS_READ_CONFIG and apdu.p1 == 0x00:
            return response(_DEVICE_INFO, SW_OK)
        return response(b"", SW_INS_NOT_SUPPORTED)
