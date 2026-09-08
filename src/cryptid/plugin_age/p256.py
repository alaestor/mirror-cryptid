"""Compressing a P-256 point read off `ykman`, and the identity stub."""

import base64
import hashlib

from .bech32 import encode
from .errors import Refused

# The DER prefix `openssl`/`ykman` emit ahead of a P-256 SubjectPublicKeyInfo's raw point
# -- fixed, because the algorithm and curve are always the same here (`-a eccp256`).
# Confirmed against a live `openssl ec ... -pubout -conv_form uncompressed` invocation
# (`SEQUENCE { SEQUENCE { OID ecPublicKey, OID prime256v1 } BIT STRING <point> }`), not
_SPKI_PREFIX_LEN = 26

TAG_BYTES = 4


def uncompressed_point(pem: bytes) -> bytes:
    """The raw 65-byte `0x04 || X || Y` SEC-1 point inside a P-256 SPKI PEM, the shape
    `ykman piv keys generate ... -F pem -` prints."""
    lines = [
        line.strip()
        for line in pem.decode().splitlines()
        if line.strip() and not line.startswith("-----")
    ]
    der = base64.b64decode("".join(lines))
    point = der[_SPKI_PREFIX_LEN:]

    if len(point) != 65 or point[0] != 0x04:
        raise Refused(
            f"expected a 65-byte uncompressed SEC-1 point in the SPKI, got {len(point)} "
            f"bytes starting {point[:1].hex()!r}"
        )

    return point


def compress(point: bytes) -> bytes:
    """The 33-byte compressed SEC-1 encoding (`0x02`/`0x03 || X`) of an uncompressed
    `0x04 || X || Y` point -- the parity of `Y`'s last byte is the whole of the
    computation (see module docstring)."""
    if len(point) != 65 or point[0] != 0x04:
        raise Refused(f"not a 65-byte uncompressed SEC-1 point: {point.hex()}")

    x, y = point[1:33], point[33:65]
    prefix = 0x02 if y[-1] % 2 == 0 else 0x03
    return bytes([prefix]) + x


def tag(compressed: bytes) -> bytes:
    """`sha256(compressed pubkey)[0:4]` -- `p256.rs::Recipient::tag`'s own definition."""
    return hashlib.sha256(compressed).digest()[:TAG_BYTES]


def stub(serial: int, slot: int, compressed: bytes) -> str:
    """The `AGE-PLUGIN-YUBIKEY-...` identity stub: `serial` (`u32` LE) `|| slot ||
    sha256(compressed pubkey)[0:4]`, Bech32-encoded under `age-plugin-yubikey-` and
    uppercased (`key.rs::Stub::to_bytes`/`Display`)."""
    payload = serial.to_bytes(4, "little") + bytes([slot]) + tag(compressed)
    return encode("age-plugin-yubikey-", payload).upper()


def recipient(compressed: bytes) -> str:
    """The `age1yubikey1...` recipient encoding -- lowercase, unlike the stub
    (`p256.rs::Recipient::Display`)."""
    return encode("age1yubikey", compressed)
