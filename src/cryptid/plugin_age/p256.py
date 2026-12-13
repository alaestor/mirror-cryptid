"""P-256 and hybrid ML-KEM-768 + P-256 key helpers, recipients, and identity stubs."""

import base64
import binascii
import hashlib

from .bech32 import encode
from .constants import (
    IDENTITY_STUB_PREFIX,
    LEGACY_RECIPIENT_PREFIX,
    TAG_RECIPIENT_PREFIX,
    TAGPQ_RECIPIENT_PREFIX,
)
from .errors import Refused

# The DER prefix `openssl`/`ykman` emit ahead of a P-256 SubjectPublicKeyInfo's raw point
# SEQUENCE { SEQUENCE { OID ecPublicKey, OID prime256v1 } BIT STRING <point> }
_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

TAG_BYTES = 4
MLKEM768_EK_BYTES = 1184
_STUB_VERSION_TAG = 0x01
_STUB_VERSION_TAGPQ = 0x02


def uncompressed_point(pem: bytes) -> bytes:
    """The raw 65-byte `0x04 || X || Y` SEC-1 point inside a P-256 SPKI PEM, the shape
    `ykman piv keys generate ... -F pem -` prints."""
    lines = pem.strip().splitlines()
    if len(lines) < 3 or (
        lines[0] != b"-----BEGIN PUBLIC KEY-----"
        or lines[-1] != b"-----END PUBLIC KEY-----"
    ):
        raise Refused("expected a PUBLIC KEY PEM for the PIV slot")
    try:
        der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    except binascii.Error as error:
        raise Refused("invalid base64 in the PIV public key PEM") from error
    if not der.startswith(_SPKI_PREFIX):
        raise Refused("PIV public key is not an uncompressed P-256 SPKI")

    point = der[len(_SPKI_PREFIX) :]

    if len(point) != 65 or point[0] != 0x04:
        raise Refused(
            f"expected a 65-byte uncompressed SEC-1 point in the SPKI, got {len(point)} "
            f"bytes starting {point[:1].hex()!r}"
        )

    return point


def spki_der(point: bytes) -> bytes:
    """The 91-byte DER SubjectPublicKeyInfo for an uncompressed P-256 SEC-1 point."""
    if len(point) != 65 or point[0] != 0x04:
        raise Refused(f"not a 65-byte uncompressed SEC-1 point: {point.hex()}")
    return _SPKI_PREFIX + point


def compress(point: bytes) -> bytes:
    """The 33-byte compressed SEC-1 encoding (`0x02`/`0x03 || X`) of an uncompressed
    `0x04 || X || Y` point: `0x02` when `Y` is even and `0x03` when `Y` is odd."""
    if len(point) != 65 or point[0] != 0x04:
        raise Refused(f"not a 65-byte uncompressed SEC-1 point: {point.hex()}")

    x, y = point[1:33], point[33:65]
    prefix = 0x02 if y[-1] % 2 == 0 else 0x03
    return bytes([prefix]) + x


def _validate_compressed(compressed: bytes) -> None:
    if len(compressed) != 33 or compressed[0] not in (0x02, 0x03):
        raise Refused(
            f"expected a 33-byte compressed SEC-1 point, got {len(compressed)} bytes"
        )


def _validate_serial_and_slot(serial: int, slot: int) -> None:
    if not 0 <= serial < 2**32 or not 0 <= slot < 2**8:
        raise Refused("PIV identity stub needs a 32-bit serial and an 8-bit slot")


def _validate_hybrid(ek_pq: bytes, uncompressed: bytes) -> None:
    if len(ek_pq) != MLKEM768_EK_BYTES:
        raise Refused(
            f"expected a {MLKEM768_EK_BYTES}-byte ML-KEM-768 encapsulation key, got {len(ek_pq)} bytes"
        )
    if len(uncompressed) != 65 or uncompressed[0] != 0x04:
        raise Refused(f"not a 65-byte uncompressed SEC-1 point: {uncompressed.hex()}")


def tag(compressed: bytes) -> bytes:
    """`sha256(compressed pubkey)[0:4]` -- `p256.rs::Recipient::tag`'s own definition."""
    _validate_compressed(compressed)
    return hashlib.sha256(compressed).digest()[:TAG_BYTES]


def stub(serial: int, slot: int, compressed: bytes) -> str:
    """The `age-plugin-yubikey` 0.6.0 v1 `tag` identity stub (`key.rs::Stub::to_bytes`):
    `serial` (`u32` LE) `|| slot || 0x01 || sha256(compressed pubkey)`, Bech32-encoded
    under `age-plugin-yubikey-` and uppercased."""
    _validate_serial_and_slot(serial, slot)
    _validate_compressed(compressed)
    digest = hashlib.sha256(compressed).digest()
    payload = serial.to_bytes(4, "little") + bytes([slot, _STUB_VERSION_TAG]) + digest
    return encode(IDENTITY_STUB_PREFIX, payload).upper()


def recipient(compressed: bytes) -> str:
    """The `age1tag1...` recipient encoding (`p256tag.rs::Recipient::Display`)."""
    _validate_compressed(compressed)
    return encode(TAG_RECIPIENT_PREFIX, compressed)


def tagpq_stub(serial: int, slot: int, ek_pq: bytes, uncompressed: bytes) -> str:
    """The `age-plugin-yubikey` 0.6.0 v2 `tagpq` identity stub (`key.rs::Stub::to_bytes`):
    `serial` (`u32` LE) `|| slot || 0x02 || sha256(ek_pq || uncompressed) ||
    sha256(uncompressed)[0:4]`, Bech32-encoded under `age-plugin-yubikey-` and uppercased."""
    _validate_serial_and_slot(serial, slot)
    _validate_hybrid(ek_pq, uncompressed)
    hybrid_pk = ek_pq + uncompressed
    digest = hashlib.sha256(hybrid_pk).digest()
    static_tag = hashlib.sha256(uncompressed).digest()[:TAG_BYTES]
    payload = (
        serial.to_bytes(4, "little")
        + bytes([slot, _STUB_VERSION_TAGPQ])
        + digest
        + static_tag
    )
    return encode(IDENTITY_STUB_PREFIX, payload).upper()


def tagpq_recipient(ek_pq: bytes, uncompressed: bytes) -> str:
    """The `age1tagpq1...` recipient encoding (`mlkem768p256tag.rs::Recipient::Display`)."""
    _validate_hybrid(ek_pq, uncompressed)
    return encode(TAGPQ_RECIPIENT_PREFIX, ek_pq + uncompressed)


def recipient_type(value: str) -> str | None:
    """Classify a hardware PIV age recipient as `'tagpq'`, `'tag'`, or `None`."""
    if value.startswith(f"{TAGPQ_RECIPIENT_PREFIX}1"):
        return "tagpq"
    if value.startswith((f"{TAG_RECIPIENT_PREFIX}1", f"{LEGACY_RECIPIENT_PREFIX}1")):
        return "tag"
    return None
