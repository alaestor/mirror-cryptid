"""Hybrid ML-KEM-768 + P-256 (`tagpq`) PIV provisioning for `age-plugin-yubikey` 0.6.0.

Implements the C2SP `piv-data` storage layout (`0x5FA100 | slot` + Iris sealing key
`0x5FC121`) and RFC 9925 unsigned X.509 certificate carrying the ML-KEM-768 SPKI
extension (`1.3.6.1.4.1.64829.3.1`), using pinned OpenSSL for ML-KEM-768 key generation
and `yubikit.piv.PivSession` for smartcard I/O.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone

from ..cards import decimal_serial
from . import p256, tool
from .errors import Refused

# Exact DER prefixes from `age-plugin-yubikey` 0.6.0 (`mlkem768p256tag/storage.rs`) and
# OpenSSL 3.5+ (`genpkey -algorithm ML-KEM-768 -provparam ml-kem.output_formats=seed-only`).
_MLKEM768_PRIVATE_PREFIX = bytes.fromhex("3054020100300b060960864801650304040204428040")
_MLKEM768_PUBLIC_PREFIX = bytes.fromhex("308204b2300b0609608648016503040402038204a100")
_MLKEM768_SEED_BYTES = 64

# C2SP piv-data constants (`piv_data.rs`).
PIV_DATA_MAGIC = b"c2sp.org/piv-data"
HYBRID_ENTRY_NAME = b"c2sp.org/piv-hybrid"
IRIS_OBJECT_ID = 0x5FC121
_IRIS_OUTER_TAG = 0xE1
_IRIS_KEY_TAG = 0xC1
_SEALING_KEY_BYTES = 32
_NONCE_BYTES = 12

# X.509 OIDs (`builder/certificate.rs`, `mlkem768p256tag/storage.rs`).
_OID_ID_ALG_UNSIGNED = "1.3.6.1.5.5.7.6.36"
_OID_MLKEM_EXTENSION = "1.3.6.1.4.1.64829.3.1"
_OID_ORGANIZATION = "2.5.4.10"
_OID_COMMON_NAME = "2.5.4.3"
_INFINITY_GENERALIZED_TIME = b"99991231235959Z"


def slot_data_object_id(slot: int) -> int:
    return 0x5FA100 | slot


def generate_mlkem768() -> tuple[bytes, bytes, bytes]:
    """Generate an ML-KEM-768 keypair in memory via pinned OpenSSL.

    Returns `(priv_der, pub_spki_der, ek_pq)` where `priv_der` is the 86-byte seed-only
    PKCS#8 DER matching `storage.rs::PRIVATE_PREFIX || dk_seed`, `pub_spki_der` is the
    1206-byte SPKI DER, and `ek_pq` is the raw 1184-byte encapsulation key.
    """
    priv_der = tool.run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "ML-KEM-768",
            "-provparam",
            "ml-kem.output_formats=seed-only",
            "-outform",
            "DER",
        ]
    )
    expected_priv_len = len(_MLKEM768_PRIVATE_PREFIX) + _MLKEM768_SEED_BYTES
    if len(priv_der) != expected_priv_len or not priv_der.startswith(
        _MLKEM768_PRIVATE_PREFIX
    ):
        raise Refused(
            f"unexpected ML-KEM-768 seed-only DER from openssl ({len(priv_der)} bytes)"
        )

    pub_spki_der = tool.run(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        stdin=priv_der,
    )
    expected_pub_len = len(_MLKEM768_PUBLIC_PREFIX) + p256.MLKEM768_EK_BYTES
    if len(pub_spki_der) != expected_pub_len or not pub_spki_der.startswith(
        _MLKEM768_PUBLIC_PREFIX
    ):
        raise Refused(
            f"unexpected ML-KEM-768 SPKI DER from openssl ({len(pub_spki_der)} bytes)"
        )

    ek_pq = pub_spki_der[len(_MLKEM768_PUBLIC_PREFIX) :]
    return priv_der, pub_spki_der, ek_pq


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    if length < 0x100:
        return bytes([0x81, length])
    if length < 0x10000:
        return b"\x82" + length.to_bytes(2, "big")
    raise Refused(f"DER length out of range: {length}")


def _der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(value: int) -> bytes:
    if value < 0:
        raise Refused("negative DER integer unsupported")
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der(0x02, raw)


def _der_oid(oid: str) -> bytes:
    arcs = [int(part) for part in oid.split(".")]
    if len(arcs) < 2 or arcs[0] > 2 or (arcs[0] < 2 and arcs[1] >= 40):
        raise Refused(f"invalid OID: {oid!r}")
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        if arc < 0:
            raise Refused(f"invalid OID arc: {oid!r}")
        chunks = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunks.append((arc & 0x7F) | 0x80)
            arc >>= 7
        out.extend(reversed(chunks))
    return _der(0x06, bytes(out))


def _der_time(dt: datetime) -> bytes:
    utc = dt.astimezone(timezone.utc)
    if 1950 <= utc.year <= 2049:
        return _der(0x17, utc.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return _der(0x18, utc.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def _der_name(organization: str, common_name: str) -> bytes:
    rdns = []
    for oid, value in (
        (_OID_ORGANIZATION, organization),
        (_OID_COMMON_NAME, common_name),
    ):
        atv = _der(0x30, _der_oid(oid) + _der(0x0C, value.encode("utf-8")))
        rdns.append(_der(0x31, atv))
    return _der(0x30, b"".join(rdns))


def unsigned_certificate_der(
    common_name: str,
    p256_spki_der: bytes,
    mlkem_spki_der: bytes,
    *,
    serial_number: int | None = None,
    not_before: datetime | None = None,
) -> bytes:
    """Build an RFC 9925 unsigned X.509 v3 certificate carrying the P-256 subject key and
    critical ML-KEM-768 SPKI extension.

    Uses `O=cryptid,CN=<common_name>` (never `O=age-plugin-yubikey`) so `age-plugin-yubikey`
    reads PIN and touch policies from live hardware attestation rather than a static cert
    extension.
    """
    if serial_number is None:
        serial_number = secrets.randbits(127) | 1
    if not_before is None:
        not_before = datetime.now(timezone.utc)

    alg_id = _der(0x30, _der_oid(_OID_ID_ALG_UNSIGNED))
    subject = _der_name("cryptid", common_name)
    validity = _der(
        0x30, _der_time(not_before) + _der(0x18, _INFINITY_GENERALIZED_TIME)
    )
    pq_extension = _der(
        0x30,
        _der_oid(_OID_MLKEM_EXTENSION)
        + _der(0x01, b"\xff")  # critical = TRUE
        + _der(0x04, mlkem_spki_der),
    )
    extensions = _der(0xA3, _der(0x30, pq_extension))
    version = _der(0xA0, _der_int(2))  # v3

    tbs = _der(
        0x30,
        version
        + _der_int(serial_number)
        + alg_id
        + subject
        + validity
        + subject
        + p256_spki_der
        + extensions,
    )
    empty_signature = _der(0x03, b"\x00")
    return _der(0x30, tbs + alg_id + empty_signature)


def _read_ber_len(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise Refused("truncated BER length in PIV Iris object")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    if first == 0x81:
        if offset >= len(data):
            raise Refused("truncated 1-byte BER length in PIV Iris object")
        return data[offset], offset + 1
    if first == 0x82:
        if offset + 2 > len(data):
            raise Refused("truncated 2-byte BER length in PIV Iris object")
        return int.from_bytes(data[offset : offset + 2], "big"), offset + 2
    raise Refused(f"unsupported BER length byte 0x{first:02x} in PIV Iris object")


def parse_iris(data: bytes) -> tuple[bytes, bytes | None]:
    """Parse a C2SP piv-data Iris object (`0x5FC121`), preserving unknown fields.

    Returns `(inner_fields, sealing_key_or_none)`. Refuses non-piv-data Iris contents so
    foreign data is never overwritten.
    """
    if not data or data[0] != _IRIS_OUTER_TAG:
        raise Refused(
            "PIV Iris object (0x5FC121) is not in C2SP piv-data layout; refusing to overwrite"
        )
    outer_len, offset = _read_ber_len(data, 1)
    if offset + outer_len != len(data):
        raise Refused("PIV Iris object (0x5FC121) has trailing or truncated bytes")

    fields = data[offset : offset + outer_len]
    pos = 0
    key: bytes | None = None
    while pos < len(fields):
        tag_first = fields[pos]
        pos += 1
        high_tag = (tag_first & 0x1F) == 0x1F
        if high_tag:
            while True:
                if pos >= len(fields):
                    raise Refused("truncated high-tag-number field in PIV Iris object")
                nxt = fields[pos]
                pos += 1
                if (nxt & 0x80) == 0:
                    break
        value_len, pos = _read_ber_len(fields, pos)
        if pos + value_len > len(fields):
            raise Refused("truncated TLV value in PIV Iris object")
        value = fields[pos : pos + value_len]
        pos += value_len
        if not high_tag and tag_first == _IRIS_KEY_TAG:
            if key is not None or len(value) != _SEALING_KEY_BYTES:
                raise Refused(
                    "invalid or duplicate sealing key in PIV Iris object (0x5FC121)"
                )
            key = value

    return fields, key


def encode_iris(existing_fields: bytes, sealing_key: bytes) -> bytes:
    if len(sealing_key) != _SEALING_KEY_BYTES:
        raise Refused("sealing key must be 32 bytes")
    body = existing_fields + bytes([_IRIS_KEY_TAG, _SEALING_KEY_BYTES]) + sealing_key
    return bytes([_IRIS_OUTER_TAG]) + _der_len(len(body)) + body


def check_slot_data_writable(raw: bytes | None) -> None:
    """Refuse overwriting a non-piv-data object in `0x5FA100 | slot`."""
    if raw is not None and not raw.startswith(PIV_DATA_MAGIC):
        raise Refused(
            "PIV slot data object holds foreign data (missing c2sp.org/piv-data header); "
            "refusing to overwrite"
        )


def _parse_bound_entries(raw: bytes, binding: bytes) -> list[tuple[bytes, int, bytes]]:
    check_slot_data_writable(raw)
    rest = raw[len(PIV_DATA_MAGIC) :]
    if len(rest) < 32:
        raise Refused("truncated binding in existing PIV slot data object")
    if rest[:32] != binding:
        # Left behind by a previous key in this slot; does not apply to the new key.
        return []
    pos = 32
    entries: list[tuple[bytes, int, bytes]] = []
    seen: set[bytes] = set()
    while pos < len(rest):
        name_len = rest[pos]
        pos += 1
        if pos + name_len + 3 > len(rest):
            raise Refused("truncated entry in existing PIV slot data object")
        name = rest[pos : pos + name_len]
        pos += name_len
        if not name or any(not 0x21 <= b <= 0x7E for b in name) or name in seen:
            raise Refused("invalid or duplicate entry name in PIV slot data object")
        kind = rest[pos]
        value_len = int.from_bytes(rest[pos + 1 : pos + 3], "big")
        pos += 3
        if pos + value_len > len(rest):
            raise Refused("truncated entry value in existing PIV slot data object")
        value = rest[pos : pos + value_len]
        pos += value_len
        seen.add(name)
        entries.append((name, kind, value))
    return entries


def encode_slot_data(
    object_id: int,
    binding: bytes,
    hybrid_priv_der: bytes,
    sealing_key: bytes | None,
    *,
    existing_raw: bytes | None = None,
) -> bytes:
    """Encode a C2SP `piv-data` object carrying `c2sp.org/piv-hybrid`.

    When `sealing_key` is provided (any `pin_policy != "never"`), encrypts `hybrid_priv_der`
    with AES-256-GCM under AAD `object_id_be3 || binding || b"c2sp.org/piv-hybrid"` and
    stores `kind = 1` (`nonce || ciphertext_with_tag`). Otherwise stores `kind = 0`.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if len(binding) != 32:
        raise Refused("PIV slot data binding must be a 32-byte SHA-256 digest")

    entries = (
        _parse_bound_entries(existing_raw, binding) if existing_raw is not None else []
    )
    for name, kind, _ in entries:
        if name == HYBRID_ENTRY_NAME and kind > 1:
            raise Refused(
                f"existing PIV slot data has unsupported hybrid entry kind {kind}"
            )

    if sealing_key is not None:
        if len(sealing_key) != _SEALING_KEY_BYTES:
            raise Refused("sealing key must be 32 bytes")
        nonce = secrets.token_bytes(_NONCE_BYTES)
        aad = object_id.to_bytes(3, "big") + binding + HYBRID_ENTRY_NAME
        ciphertext = AESGCM(sealing_key).encrypt(nonce, hybrid_priv_der, aad)
        entry_kind, entry_value = 1, nonce + ciphertext
    else:
        entry_kind, entry_value = 0, hybrid_priv_der

    kept = [entry for entry in entries if entry[0] != HYBRID_ENTRY_NAME]
    kept.append((HYBRID_ENTRY_NAME, entry_kind, entry_value))

    out = bytearray(PIV_DATA_MAGIC)
    out.extend(binding)
    for name, kind, value in kept:
        if len(name) > 0xFF or len(value) > 0xFFFF:
            raise Refused("PIV slot data entry exceeds format limits")
        out.append(len(name))
        out.extend(name)
        out.append(kind)
        out.extend(len(value).to_bytes(2, "big"))
        out.extend(value)
    return bytes(out)


def _connect_device(serial: str):
    from ykman.device import list_all_devices
    from yubikit.core.smartcard import SmartCardConnection

    wanted = decimal_serial(serial)
    matches = [
        device
        for device, info in list_all_devices((SmartCardConnection,))
        if decimal_serial(info.serial) == wanted
    ]
    if len(matches) != 1:
        raise Refused(
            f"expected one connected YubiKey with serial {serial}; found {len(matches)}"
        )
    return matches[0]


def _read_optional_object(session, object_id: int) -> bytes | None:
    from yubikit.core.smartcard import SW, ApduError

    try:
        return session.get_object(object_id)
    except ApduError as error:
        if error.sw == SW.FILE_NOT_FOUND:
            return None
        raise


def generate_on_card(
    serial: str,
    slot: int,
    pin: str,
    management_key: str,
    pin_policy: str,
    touch_policy: str,
    common_name: str,
) -> tuple[bytes, bytes]:
    """Generate a `tagpq` (ML-KEM-768 + P-256) identity in PIV `slot`.

    Performs OpenSSL ML-KEM-768 generation and PIV object pre-flight checks before
    mutating the slot. Writes the C2SP `piv-data` object before the RFC 9925 unsigned
    certificate so a half-written slot never advertises a hybrid recipient without a seed.

    Returns `(uncompressed_p256_point, ek_pq)`.
    """
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from yubikit.core import CommandError, InvalidPinError, NotSupportedError, Tlv
    from yubikit.core.smartcard import ApduError, SmartCardConnection
    from yubikit.piv import (
        KEY_TYPE,
        OBJECT_ID,
        PIN_POLICY,
        SLOT,
        TAG_CERT_INFO,
        TAG_CERTIFICATE,
        TAG_LRC,
        TOUCH_POLICY,
        PivSession,
    )

    try:
        key_bytes = bytes.fromhex(management_key)
    except ValueError as error:
        raise Refused(f"invalid PIV management key hex: {error}") from error

    # Generate ML-KEM-768 before touching the smartcard.
    priv_der, mlkem_spki_der, ek_pq = generate_mlkem768()
    slot_enum = SLOT(slot)
    slot_obj_id = slot_data_object_id(slot)

    try:
        device = _connect_device(serial)
        with device.open_connection(SmartCardConnection) as connection:
            session = PivSession(connection)
            session.authenticate(key_bytes)
            if pin_policy != "never":
                session.verify_pin(pin)

            # Pre-flight before generating any key on hardware.
            existing_slot_data = _read_optional_object(session, slot_obj_id)
            check_slot_data_writable(existing_slot_data)

            sealing_key: bytes | None = None
            if pin_policy != "never":
                iris_raw = _read_optional_object(session, IRIS_OBJECT_ID)
                if iris_raw is None:
                    iris_fields, sealing_key = b"", None
                else:
                    iris_fields, sealing_key = parse_iris(iris_raw)
                if sealing_key is None:
                    sealing_key = secrets.token_bytes(_SEALING_KEY_BYTES)
                    expected_iris = encode_iris(iris_fields, sealing_key)
                    session.put_object(IRIS_OBJECT_ID, expected_iris)
                    if _read_optional_object(session, IRIS_OBJECT_ID) != expected_iris:
                        raise Refused(
                            "PIV Iris sealing key read-back did not match what was written; "
                            "refusing to proceed"
                        )

            pubkey = session.generate_key(
                slot_enum,
                KEY_TYPE.ECCP256,
                PIN_POLICY[pin_policy.upper()],
                TOUCH_POLICY[touch_policy.upper()],
            )
            uncompressed = pubkey.public_bytes(
                Encoding.X962, PublicFormat.UncompressedPoint
            )
            p256_spki_der = p256.spki_der(uncompressed)
            binding = hashlib.sha256(p256_spki_der).digest()

            slot_data = encode_slot_data(
                slot_obj_id,
                binding,
                priv_der,
                sealing_key,
                existing_raw=existing_slot_data,
            )
            session.put_object(slot_obj_id, slot_data)

            cert_der = unsigned_certificate_der(
                common_name, p256_spki_der, mlkem_spki_der
            )
            cert_tlv = (
                Tlv(TAG_CERTIFICATE, cert_der)
                + Tlv(TAG_CERT_INFO, b"\x00")
                + Tlv(TAG_LRC)
            )
            session.put_object(OBJECT_ID.from_slot(slot_enum), cert_tlv)
    except Refused:
        raise
    except (
        ApduError,
        CommandError,
        InvalidPinError,
        NotSupportedError,
        OSError,
        ValueError,
        RuntimeError,
    ) as error:
        raise Refused(f"PIV tagpq generation failed: {error}") from error

    return uncompressed, ek_pq
