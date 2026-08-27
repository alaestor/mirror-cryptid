"""Bytes in, bytes out. A command APDU is `(cla, ins, p1, p2, data)`; a response is
`(data, sw1, sw2)`. No parsing of transport framing (T=0/T=1, chaining, `GET RESPONSE`)
lives here -- callers hand the responder one already-assembled command and get one
already-assembled response, which is all either applet's own tests need. Speaks only ISO
7816-4 vocabulary, not PIV's or OpenPGP's.
"""

from __future__ import annotations

from dataclasses import dataclass

# Status words used by both applets' state machines below, named per ISO 7816-4 / the
# OpenPGP card 3.4 spec (Table in section 7.3) / SP 800-73-4 Part 2 sections 3.2.1-3.2.4.
SW_OK = (0x90, 0x00)
SW_WRONG_LENGTH = (0x67, 0x00)
SW_SECURITY_NOT_SATISFIED = (0x69, 0x82)
SW_AUTH_METHOD_BLOCKED = (0x69, 0x83)
SW_CONDITIONS_NOT_SATISFIED = (0x69, 0x85)
SW_FILE_NOT_FOUND = (0x6A, 0x82)
SW_INCORRECT_PARAMETERS = (0x6A, 0x80)
SW_KEY_REFERENCE_NOT_FOUND = (0x6A, 0x88)
SW_WRONG_P1P2 = (0x6B, 0x00)
SW_INS_NOT_SUPPORTED = (0x6D, 0x00)


def sw_retries_remaining(count: int) -> tuple[int, int]:
    """'63 CX': verification failed, X further retries remain."""
    return (0x63, 0xC0 | count)


@dataclass(frozen=True)
class CommandAPDU:
    cla: int
    ins: int
    p1: int
    p2: int
    data: bytes = b""

    @classmethod
    def parse(cls, raw: bytes) -> "CommandAPDU":
        if len(raw) < 4:
            raise ValueError("an APDU header is at least 4 bytes")
        cla, ins, p1, p2 = raw[0], raw[1], raw[2], raw[3]
        if len(raw) == 4:
            return cls(cla, ins, p1, p2, b"")
        lc = raw[4]
        data = raw[5 : 5 + lc]
        if len(data) != lc:
            raise ValueError("Lc does not match the data actually present")
        return cls(cla, ins, p1, p2, data)


def response(data: bytes, sw: tuple[int, int]) -> bytes:
    return data + bytes(sw)


def tlv(tag: int, value: bytes) -> bytes:
    """BER-TLV encoding of one data object: a 1- or 2-byte tag (2-byte tags are those
    whose low byte of the first byte would be '1F', per ISO/IEC 7816-4 -- OpenPGP's own
    two-byte tags like '5F 52' follow this), a short-form length (every DO either applet
    returns is well under 128 bytes -- see the module docstring on chaining/GET RESPONSE
    not being modelled), then the value itself."""
    if tag > 0xFF:
        tag_bytes = tag.to_bytes(2, "big")
    else:
        tag_bytes = bytes([tag])
    if len(value) >= 0x80:
        raise ValueError("only short-form BER-TLV lengths are modelled")
    return tag_bytes + bytes([len(value)]) + value
