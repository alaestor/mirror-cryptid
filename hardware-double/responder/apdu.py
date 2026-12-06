"""Bytes in, bytes out. A command APDU is `(cla, ins, p1, p2, data, le)`; a response is
`(data, sw1, sw2)`. Command chaining and `GET RESPONSE` reassembly are not this module's
job either -- that is `reader/client.py`'s `Card`, which is the one place a raw APDU
sequence (as opposed to one already-dechained command) is ever seen -- but parsing `Le`
and encoding/decoding long-form BER-TLV lengths are, since those are properties of a
single APDU rather than a sequence of them. Speaks only ISO 7816-4 vocabulary, not PIV's
or OpenPGP's.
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
    """'63 CX': verification failed, X further retries remain (clamped to 0..15)."""
    return (0x63, 0xC0 | min(max(count, 0), 15))


@dataclass(frozen=True)
class CommandAPDU:
    cla: int
    ins: int
    p1: int
    p2: int
    data: bytes = b""
    le: int | None = None

    @classmethod
    def parse(cls, raw: bytes) -> "CommandAPDU":
        # Short (non-extended) APDUs only, per ISO/IEC 7816-4 section 5.1's four cases --
        # extended Lc/Le is not modelled, matching the ATR's own Card Capabilities claim
        # (`reader/client.py`'s `ATR`, compact-TLV byte 3: chaining yes, extended-length
        # no). Case 1 (no data, no Le) and case 3 (Lc + data, no Le) were already handled;
        # case 2 (Le only, no data -- `GET RESPONSE`'s own shape) and case 4 (Lc + data +
        # trailing Le) are new, needed once a response can outgrow one APDU.
        if len(raw) < 4:
            raise ValueError("an APDU header is at least 4 bytes")
        cla, ins, p1, p2 = raw[0], raw[1], raw[2], raw[3]
        if len(raw) == 4:
            return cls(cla, ins, p1, p2, b"")
        if len(raw) == 5:
            # Case 2S: 'Le' only, '00' meaning 256 per the spec's own convention.
            return cls(cla, ins, p1, p2, b"", raw[4] or 256)
        lc = raw[4]
        if lc == 0:
            raise ValueError("Lc must be non-zero when data is present")
        data = raw[5 : 5 + lc]
        if len(data) != lc:
            raise ValueError("Lc does not match the data actually present")
        rest = raw[5 + lc :]
        if len(rest) == 0:
            return cls(cla, ins, p1, p2, data)
        if len(rest) == 1:
            # Case 4S: Lc + data + trailing 'Le'.
            return cls(cla, ins, p1, p2, data, rest[0] or 256)
        raise ValueError("unexpected trailing bytes after Lc-sized data")


def response(data: bytes, sw: tuple[int, int]) -> bytes:
    return data + bytes(sw)


def encode_ber_length(length: int) -> bytes:
    """ISO/IEC 7816-4 / X.690's BER-TLV length: short-form (one byte, '00'-'7F') under
    128, long-form above it -- a length-of-the-length byte with its top bit set ('81' for
    one length byte, '82' for two, matching what a ~289-byte PIV certificate needs) then
    the length itself, big-endian. This double never needs three or more length bytes
    (nothing it models approaches 64KiB), so only those two long-form widths are
    produced."""
    if length < 0x80:
        return bytes([length])
    if length < 0x100:
        return bytes([0x81, length])
    if length < 0x10000:
        return bytes([0x82]) + length.to_bytes(2, "big")
    raise ValueError("length too large for the long-form widths this double models")


def decode_ber_length(data: bytes) -> tuple[int, bytes] | None:
    """The inverse of `encode_ber_length`: reads one BER-TLV length (short- or long-form)
    off the front of `data`, returning `(length, rest)`, or `None` if `data` is too short
    or names a long-form width this double doesn't produce."""
    if len(data) < 1:
        return None
    first = data[0]
    if first < 0x80:
        return first, data[1:]
    width = first & 0x7F
    if width not in (1, 2) or len(data) < 1 + width:
        return None
    return int.from_bytes(data[1 : 1 + width], "big"), data[1 + width :]


def _decode_tag(data: bytes) -> tuple[int, bytes]:
    """The inverse of `tlv()`'s own tag encoding: one byte, or two when the first byte's
    low five bits are all set ('1F') -- ISO/IEC 7816-4's multi-byte-tag marker, which is
    exactly the bit pattern '7F'/'5F' (this module's own two-byte tags) share and
    'B6'/'92'/'4D' and friends (this double's one-byte ones) do not."""
    if not data:
        raise ValueError("no tag to decode")
    first = data[0]
    if first & 0x1F == 0x1F:
        if len(data) < 2:
            raise ValueError("truncated two-byte tag")
        if data[1] & 0x80:
            raise ValueError("BER-TLV tags longer than two bytes are not supported")
        return (first << 8) | data[1], data[2:]
    return first, data[1:]


def decode_tlv(data: bytes) -> list[tuple[int, bytes]]:
    """Parse one level of BER-TLV objects (tag, length, value) out of `data`, stopping
    once it is exhausted -- the inverse of `tlv()`, for the handful of DOs this double
    needs to read out of a client's own request rather than only build for a response."""
    entries: list[tuple[int, bytes]] = []
    while data:
        tag, data = _decode_tag(data)
        parsed = decode_ber_length(data)
        if parsed is None:
            raise ValueError("truncated BER-TLV length")
        length, data = parsed
        if len(data) < length:
            raise ValueError("BER-TLV value shorter than its declared length")
        entries.append((tag, data[:length]))
        data = data[length:]
    return entries


def decode_tlv_lengths(data: bytes) -> list[tuple[int, int]]:
    """Like `decode_tlv`, but for a DO that holds only tag+length headers with no value
    bytes of its own -- the OpenPGP card's Cardholder Private Key Template ('7F48'),
    which declares the lengths of components that follow concatenated in a sibling DO
    ('5F48') rather than carrying them itself (section 4.4.3.12)."""
    entries: list[tuple[int, int]] = []
    while data:
        tag, data = _decode_tag(data)
        parsed = decode_ber_length(data)
        if parsed is None:
            raise ValueError("truncated BER-TLV length")
        length, data = parsed
        entries.append((tag, length))
    return entries


def tlv(tag: int, value: bytes) -> bytes:
    """BER-TLV encoding of one data object: a 1- or 2-byte tag (2-byte tags are those
    whose low byte of the first byte would be '1F', per ISO/IEC 7816-4 -- OpenPGP's own
    two-byte tags like '5F 52' follow this), a BER length (short- or long-form, see
    `encode_ber_length`), then the value itself."""
    if tag > 0xFF:
        tag_bytes = tag.to_bytes(2, "big")
    else:
        tag_bytes = bytes([tag])
    return tag_bytes + encode_ber_length(len(value)) + value
