"""A PIV applet double supporting PIN/PUK, management auth, keygen/import, sign, ECDH, and attest."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

from .apdu import (
    SW_AUTH_METHOD_BLOCKED,
    SW_CONDITIONS_NOT_SATISFIED,
    SW_FILE_NOT_FOUND,
    SW_INCORRECT_PARAMETERS,
    SW_INS_NOT_SUPPORTED,
    SW_KEY_REFERENCE_NOT_FOUND,
    SW_OK,
    SW_SECURITY_NOT_SATISFIED,
    SW_WRONG_P1P2,
    CommandAPDU,
    decode_tlv,
    response,
    sw_retries_remaining,
    tlv,
)
from .des import triple_des_ecb_encrypt
from .management import FIRMWARE, SERIAL

_DEFAULT_PIN = b"123456\xff\xff"
_DEFAULT_PUK = b"12345678"
_DEFAULT_MANAGEMENT_KEY = bytes.fromhex(
    "010203040506070801020304050607080102030405060708"
)
_DEFAULT_RETRIES = 3

_KEY_REF_PIN = 0x80
_KEY_REF_PUK = 0x81
_KEY_REF_MGMT = 0x9B
# The four standard PIV key references plus all twenty "retired" ones ('82'-'95') --
# `age-plugin-yubikey` discovers identities by scanning this retired range
# (`yubikit.piv.SLOT`'s `RETIRED1`..`RETIRED20`, confirmed against `age-plugin-yubikey`'s
# `src/key.rs`), so this responder accepts GENERATE/SIGN/AGREE across all of them.
_KEY_REFERENCES = frozenset(
    {0x9A, 0x9C, 0x9D, 0x9E} | {slot for slot in range(0x82, 0x96)}
)

# PIV management key algorithm identifiers and their key lengths in bytes.
_ALGORITHM_TDES = 0x03
_MANAGEMENT_KEY_LENGTHS = {_ALGORITHM_TDES: 24, 0x08: 16, 0x0A: 24, 0x0C: 32}

_ALGORITHM_ECCP256 = 0x11
_INS_IMPORT_KEY = 0xFE

# SET MANAGEMENT KEY (INS 'FF', proprietary to YubiKey's PIV applet -- not SP 800-73-4).
_TAG_MANAGEMENT_KEY = 0x9B

# TAG_PIN_POLICY ('AA') and TAG_TOUCH_POLICY ('AB') values per `yubikit.piv`.
_TAG_PIN_POLICY = 0xAA
_TAG_TOUCH_POLICY = 0xAB
_PIN_POLICY_DEFAULT = 0x00
_PIN_POLICY_NEVER = 0x01
_PIN_POLICY_ONCE = 0x02
_PIN_POLICY_ALWAYS = 0x03
_VALID_PIN_POLICIES = frozenset(
    {_PIN_POLICY_DEFAULT, _PIN_POLICY_NEVER, _PIN_POLICY_ONCE, _PIN_POLICY_ALWAYS}
)
_TOUCH_POLICY_DEFAULT = 0x00
_TOUCH_POLICY_NEVER = 0x01
_TOUCH_POLICY_ALWAYS = 0x02
_TOUCH_POLICY_CACHED = 0x03
_VALID_TOUCH_POLICIES = frozenset(
    {
        _TOUCH_POLICY_DEFAULT,
        _TOUCH_POLICY_NEVER,
        _TOUCH_POLICY_ALWAYS,
        _TOUCH_POLICY_CACHED,
    }
)
_MGMT_TOUCH_POLICIES = {
    0xFF: _TOUCH_POLICY_NEVER,
    0xFE: _TOUCH_POLICY_ALWAYS,
    0xFD: _TOUCH_POLICY_CACHED,
}

# A slot whose key was generated without an explicit policy tag takes the default its
# firmware programs for that slot, which is what an attestation then reports -- "default"
# is never itself an answer. Every slot defaults to touch never; the PIN default is once
# per session except for the two slots Yubico singles out, signature ('9C') and card
# authentication ('9E').
_SLOT_DEFAULT_PIN_POLICY = {0x9C: _PIN_POLICY_ALWAYS, 0x9E: _PIN_POLICY_NEVER}

# ATTEST (INS 'F9'), proprietary to YubiKey's PIV applet. Slot 'F9' holds a key whose
# certificate vouches that the key in some other slot was generated on the device rather
# than imported, and carries that slot's PIN and touch policies in the extension below.
# `age-plugin-yubikey` reads policies from a
# certificate's own copy of this extension only for certificates it wrote itself
# (`util.rs::Metadata::extract` keys off the subject organisation), falling back to a
# live attestation for every foreign one -- which is every certificate cryptid lands,
# deliberately, since impersonating the plugin's subject would blind drift detection.
_INS_ATTEST = 0xF9
# OID 1.3.6.1.4.1.41482.3.8: two bytes, PIN policy then touch policy. Both vocabularies
# are numbered the same way the GENERATE tags are ('01'/'02'/'03' for PIN
# never/once/always and touch never/always/cached), less GENERATE's own "default" ('00').
_POLICY_EXTENSION_OID = "1.3.6.1.4.1.41482.3.8"
# Fixed rather than computed from the clock: an attestation this double signs proves
# nothing about provenance anyway, and a stable validity window keeps its output
# reproducible. The window only has to contain the moment a client parses it.
_ATTESTATION_NOT_BEFORE = datetime(2020, 1, 1, tzinfo=timezone.utc)
_ATTESTATION_NOT_AFTER = datetime(2099, 1, 1, tzinfo=timezone.utc)

# SP 800-73-4 Part 2, section 3.1.1 -- the tags making up SELECT's Application Property
# Template, and the two halves of the PIV card application AID: NIST's registered
# application provider identifier, and the application's own extension of it.
_TAG_APPLICATION_PROPERTY_TEMPLATE = 0x61
_TAG_APPLICATION_IDENTIFIER = 0x4F
_TAG_APPLICATION_LABEL = 0x50
_TAG_ALLOCATION_AUTHORITY = 0x79
_RID = bytes.fromhex("A000000308")
_PIX = bytes.fromhex("000010000100")
_APPLICATION_LABEL = b"YubiKey PIV"

# SP 800-73-4 Part 1, section 3.1.2 -- the two objects a client reads to identify a PIV
# card, and which a real applet ships populated from the factory rather than leaving for
# PUT DATA to create. `scdaemon` reads both before it will treat the applet as usable.
_OBJECT_CHUID = bytes.fromhex("5FC102")
_OBJECT_DISCOVERY = bytes.fromhex("5FC107")
# Cardholder Iris Images (SP 800-73-4) -- PIN-protected on read; C2SP piv-data stores
# the AES-256-GCM sealing key for hybrid ML-KEM-768 seeds here.
_OBJECT_IRIS = bytes.fromhex("5FC121")
# The Card Holder Unique Identifier's own fields: FASC-N ('30'), GUID ('34'), expiry date
# ('35' -- 'YYYYMMDD' in ASCII), signature ('3E', empty: the double signs nothing) and the
# error-detection code ('FE', empty by definition). The FASC-N is the all-purpose
# non-federal placeholder every non-government PIV implementation uses.
_DEFAULT_CHUID = (
    bytes.fromhex("3019D4E739DA739CED39CE739D836858210842108421C84210C3EB")
    + bytes.fromhex("3410")
    + bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    + b"\x35\x08"
    + b"20300101"
    + bytes.fromhex("3E00FE00")
)
# The Discovery Object is a '7E' template holding the AID and the PIN usage policy
# ('5F2F': application PIN only, no global PIN).
_DEFAULT_DISCOVERY = (
    b"\x7e\x12" + b"\x4f\x0b" + _RID + _PIX + bytes.fromhex("5F2F024000")
)


def _default_objects() -> dict[bytes, bytes]:
    """The objects a factory-fresh applet already serves. A fresh double used to start
    with none at all, so every GET DATA answered 'file not found' and clients that
    identify a card by reading CHUID and Discovery concluded there was no PIV applet."""
    return {_OBJECT_CHUID: _DEFAULT_CHUID, _OBJECT_DISCOVERY: _DEFAULT_DISCOVERY}


def _pad(data: bytes) -> bytes:
    """Both the PIN and PUK are compared as fixed 8-byte fields, short values padded
    with 'FF' per SP 800-73-4 section 2.4.3."""
    if len(data) > 8:
        raise ValueError("PIV PIN/PUK cannot exceed 8 bytes")
    return data.ljust(8, b"\xff")


def _parse_generate_request(data: bytes) -> tuple[int, int, int] | None:
    """Parse `AC <len> ...` for GENERATE ASYMMETRIC KEY PAIR, returning
    `(algorithm, pin_policy, touch_policy)` or `None` if malformed."""
    try:
        outer = decode_tlv(data)
        if len(outer) != 1 or outer[0][0] != 0xAC:
            return None
        inner = decode_tlv(outer[0][1])
    except ValueError:
        return None
    algorithm: int | None = None
    pin_policy = _PIN_POLICY_DEFAULT
    touch_policy = _TOUCH_POLICY_DEFAULT
    seen: set[int] = set()
    for tag, value in inner:
        if tag in seen or len(value) != 1:
            return None
        seen.add(tag)
        if tag == 0x80:
            algorithm = value[0]
        elif tag == _TAG_PIN_POLICY:
            if value[0] not in _VALID_PIN_POLICIES:
                return None
            pin_policy = value[0]
        elif tag == _TAG_TOUCH_POLICY:
            if value[0] not in _VALID_TOUCH_POLICIES:
                return None
            touch_policy = value[0]
        else:
            return None
    if algorithm is None:
        return None
    return algorithm, pin_policy, touch_policy


def _parse_general_authenticate_ecc(data: bytes) -> tuple[int, bytes] | None:
    """Parse `7C <len> ...` for ECCP256 GENERAL AUTHENTICATE, returning
    `(0x81, digest)` for sign or `(0x85, point)` for key agreement, or `None`."""
    try:
        outer = decode_tlv(data)
        if len(outer) != 1 or outer[0][0] != 0x7C:
            return None
        inner = decode_tlv(outer[0][1])
    except ValueError:
        return None
    fields = dict(inner)
    if len(fields) != len(inner) or fields.get(0x82) != b"":
        return None
    other_tags = set(fields) - {0x82}
    if other_tags == {0x81}:
        return 0x81, fields[0x81]
    if other_tags == {0x85}:
        return 0x85, fields[0x85]
    return None


@dataclass
class _Counter:
    value: bytes
    retries_left: int = _DEFAULT_RETRIES
    retry_limit: int = _DEFAULT_RETRIES

    def blocked(self) -> bool:
        return self.retries_left == 0

    def check(self, candidate: bytes) -> bool:
        if self.blocked():
            return False
        if _pad(candidate) == self.value:
            self.retries_left = self.retry_limit
            return True
        self.retries_left -= 1
        return False


@dataclass
class PIVApplet:
    pin: _Counter = field(default_factory=lambda: _Counter(_pad(_DEFAULT_PIN)))
    puk: _Counter = field(default_factory=lambda: _Counter(_pad(_DEFAULT_PUK)))
    management_key: bytes = _DEFAULT_MANAGEMENT_KEY
    management_algorithm: int = _ALGORITHM_TDES
    management_touch_policy: int = _TOUCH_POLICY_NEVER
    pin_verified: bool = False
    # Single-use PIN freshness for PIN_POLICY_ALWAYS, distinct from session `pin_verified`:
    # a PIN-always key op consumes `pin_fresh` while leaving session `pin_verified` intact
    # so subsequent PIN-protected GET DATA (e.g. Iris 0x5FC121) still succeeds.
    pin_fresh: bool = False
    management_key_authenticated: bool = False
    # Generated and imported keys keyed by slot reference (`_KEY_REFERENCES`).
    keys: dict[int, ec.EllipticCurvePrivateKey] = field(default_factory=dict)
    imported_slots: set[int] = field(default_factory=set)
    # Per-slot PIN and touch policies (`_TAG_PIN_POLICY` / `_TAG_TOUCH_POLICY`).
    pin_policies: dict[int, int] = field(default_factory=dict)
    touch_policies: dict[int, int] = field(default_factory=dict)
    # Slot 'F9'. Minted once per card and deliberately absent from `reset()`: a real
    # applet's attestation key is installed at the factory and survives `piv reset`,
    # which is why attestation still answers on a freshly reset token.
    attestation_key: ec.EllipticCurvePrivateKey = field(
        default_factory=lambda: ec.generate_private_key(ec.SECP256R1())
    )
    # PUT DATA/GET DATA objects (SP 800-73-4 section 3.1.2), keyed by raw object ID.
    objects: dict[bytes, bytes] = field(default_factory=_default_objects)
    _pending_witness: bytes | None = None

    def reset(self) -> None:
        self.pin = _Counter(_pad(_DEFAULT_PIN))
        self.puk = _Counter(_pad(_DEFAULT_PUK))
        self.management_key = _DEFAULT_MANAGEMENT_KEY
        self.management_algorithm = _ALGORITHM_TDES
        self.management_touch_policy = _TOUCH_POLICY_NEVER
        self.pin_verified = False
        self.pin_fresh = False
        self.management_key_authenticated = False
        self.keys = {}
        self.imported_slots = set()
        self.pin_policies = {}
        self.touch_policies = {}
        self.objects = _default_objects()
        self._pending_witness = None

    def deselect(self) -> None:
        """What a real card actually does across a power cycle (ATR reset): PIN/PUK
        values, retry counters, and generated keys are non-volatile and survive; only
        session state (PIN verification, management-key authentication, an in-progress
        GENERAL AUTHENTICATE handshake) is cleared -- see `OpenPGPApplet.deselect()`'s
        own docstring for how this was found empirically, not reasoned out in advance."""
        self.pin_verified = False
        self.pin_fresh = False
        self.management_key_authenticated = False
        self._pending_witness = None

    def select_response(self) -> bytes:
        """SP 800-73-4 Part 2, section 3.1.1: SELECT answers with an Application Property
        Template ('61'), carrying the application's own PIX ('4F') and, nested under '79',
        the NIST RID it allocates from. Answering SELECT with an empty body is what a
        card-edge that has nothing to say would do, and clients that only ever SELECT to
        switch applets accept it -- but `scdaemon` parses this template to decide the
        applet is PIV, and silently moves on to the next application without it."""
        return tlv(
            _TAG_APPLICATION_PROPERTY_TEMPLATE,
            tlv(_TAG_APPLICATION_IDENTIFIER, _PIX)
            + tlv(_TAG_ALLOCATION_AUTHORITY, tlv(_TAG_APPLICATION_IDENTIFIER, _RID))
            + tlv(_TAG_APPLICATION_LABEL, _APPLICATION_LABEL),
        )

    def handle(self, apdu: CommandAPDU) -> bytes:
        if apdu.ins == 0xFA:
            if not (self.management_key_authenticated and self.pin_verified):
                return response(b"", SW_SECURITY_NOT_SATISFIED)
            if apdu.data or not apdu.p1 or not apdu.p2:
                return response(b"", SW_INCORRECT_PARAMETERS)
            self.pin = _Counter(_pad(_DEFAULT_PIN), apdu.p1, apdu.p1)
            self.puk = _Counter(_pad(_DEFAULT_PUK), apdu.p2, apdu.p2)
            self.pin_verified = False
            self.pin_fresh = False
            return response(b"", SW_OK)
        if apdu.ins == 0x20:
            return self._verify(apdu)
        if apdu.ins == 0x24:
            return self._change_reference_data(apdu)
        if apdu.ins == 0x2C:
            return self._reset_retry_counter(apdu)
        if apdu.ins == 0x87:
            return self._general_authenticate(apdu)
        if apdu.ins == 0xFB:
            return self._reset_applet(apdu)
        if apdu.ins == 0xFD:
            return self._get_version(apdu)
        if apdu.ins == 0xF7:
            return self._get_metadata(apdu)
        if apdu.ins == 0xF8:
            return response(SERIAL, SW_OK)
        if apdu.ins == 0x47:
            return self._generate_asymmetric_key_pair(apdu)
        if apdu.ins == _INS_IMPORT_KEY:
            return self._import_key(apdu)
        if apdu.ins == 0xCB:
            return self._get_data(apdu)
        if apdu.ins == 0xDB:
            return self._put_data(apdu)
        if apdu.ins == 0xFF:
            return self._set_management_key(apdu)
        if apdu.ins == _INS_ATTEST:
            return self._attest(apdu)
        return response(b"", SW_INS_NOT_SUPPORTED)

    def _verify(self, apdu: CommandAPDU) -> bytes:
        if apdu.p2 != _KEY_REF_PIN:
            return response(b"", SW_WRONG_P1P2)
        if apdu.p1 == 0xFF:
            if apdu.data:
                return response(b"", SW_INCORRECT_PARAMETERS)
            self.pin_verified = False
            self.pin_fresh = False
            return response(b"", SW_OK)
        if apdu.p1 != 0x00:
            return response(b"", SW_WRONG_P1P2)
        if not apdu.data:
            if self.pin.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            if self.pin_verified:
                return response(b"", SW_OK)
            return response(b"", sw_retries_remaining(self.pin.retries_left))
        if len(apdu.data) > 8:
            return response(b"", SW_INCORRECT_PARAMETERS)
        if self.pin.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        if self.pin.check(apdu.data):
            self.pin_verified = True
            self.pin_fresh = True
            return response(b"", SW_OK)
        self.pin_verified = False
        self.pin_fresh = False
        if self.pin.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        return response(b"", sw_retries_remaining(self.pin.retries_left))

    def _change_reference_data(self, apdu: CommandAPDU) -> bytes:
        if apdu.p1 != 0x00 or apdu.p2 not in (_KEY_REF_PIN, _KEY_REF_PUK):
            return response(b"", SW_WRONG_P1P2)
        if len(apdu.data) != 16:
            return response(b"", SW_INCORRECT_PARAMETERS)
        counter = self.pin if apdu.p2 == _KEY_REF_PIN else self.puk
        if counter.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        current, new = apdu.data[:8], apdu.data[8:]
        if not counter.check(current):
            if apdu.p2 == _KEY_REF_PIN:
                self.pin_verified = False
                self.pin_fresh = False
            if counter.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            return response(b"", sw_retries_remaining(counter.retries_left))
        raw_new = new.rstrip(b"\xff")
        if not (6 <= len(raw_new) <= 8):
            return response(b"", SW_INCORRECT_PARAMETERS)
        counter.value = _pad(new)
        if apdu.p2 == _KEY_REF_PIN:
            self.pin_verified = True
            self.pin_fresh = True
        return response(b"", SW_OK)

    def _reset_retry_counter(self, apdu: CommandAPDU) -> bytes:
        if apdu.p1 != 0x00 or apdu.p2 != _KEY_REF_PIN:
            return response(b"", SW_WRONG_P1P2)
        if len(apdu.data) != 16:
            return response(b"", SW_INCORRECT_PARAMETERS)
        if self.puk.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        puk, new_pin = apdu.data[:8], apdu.data[8:]
        if not self.puk.check(puk):
            self.pin_verified = False
            self.pin_fresh = False
            if self.puk.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            return response(b"", sw_retries_remaining(self.puk.retries_left))
        raw_new_pin = new_pin.rstrip(b"\xff")
        if not (6 <= len(raw_new_pin) <= 8):
            return response(b"", SW_INCORRECT_PARAMETERS)
        self.pin = _Counter(_pad(new_pin), self.pin.retry_limit, self.pin.retry_limit)
        self.pin_verified = False
        self.pin_fresh = False
        return response(b"", SW_OK)

    def _general_authenticate(self, apdu: CommandAPDU) -> bytes:
        if apdu.p1 == _ALGORITHM_ECCP256:
            parsed = _parse_general_authenticate_ecc(apdu.data)
            if parsed is not None and parsed[0] == 0x85:
                return self._key_agree(apdu, parsed[1])
            return self._sign(apdu, parsed[1] if parsed is not None else None)
        algorithm = apdu.p1 or _ALGORITHM_TDES  # P1=0 is the legacy 3DES alias.
        if algorithm != self.management_algorithm or apdu.p2 != _KEY_REF_MGMT:
            return response(b"", SW_WRONG_P1P2)
        block_size = 8 if algorithm == _ALGORITHM_TDES else 16
        self.management_key_authenticated = False
        if apdu.data == b"\x7c\x02\x80\x00":
            witness = bytes(range(1, block_size + 1))
            self._pending_witness = witness
            return response(
                tlv(0x7C, tlv(0x80, self._encrypt_management(witness))), SW_OK
            )

        witness = self._pending_witness
        self._pending_witness = None
        if witness is None:
            return response(b"", SW_CONDITIONS_NOT_SATISFIED)
        try:
            [(tag, body)] = decode_tlv(apdu.data)
            fields = decode_tlv(body)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)
        tags = [field[0] for field in fields]
        if tag != 0x7C or tags not in ([0x80, 0x81], [0x80, 0x81, 0x82]):
            return response(b"", SW_INCORRECT_PARAMETERS)
        if len(fields) == 3 and fields[2][1]:
            return response(b"", SW_INCORRECT_PARAMETERS)
        decrypted, challenge = fields[0][1], fields[1][1]
        if len(decrypted) != block_size or len(challenge) != block_size:
            return response(b"", SW_INCORRECT_PARAMETERS)
        if decrypted != witness:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        self.management_key_authenticated = True
        return response(
            tlv(0x7C, tlv(0x82, self._encrypt_management(challenge))), SW_OK
        )

    def _encrypt_management(self, block: bytes) -> bytes:
        if self.management_algorithm == _ALGORITHM_TDES:
            return triple_des_ecb_encrypt(block, self.management_key)
        encryptor = Cipher(algorithms.AES(self.management_key), modes.ECB()).encryptor()
        return encryptor.update(block) + encryptor.finalize()

    def _pin_policy(self, slot: int) -> int:
        configured = self.pin_policies.get(slot, _PIN_POLICY_DEFAULT)
        return configured or _SLOT_DEFAULT_PIN_POLICY.get(slot, _PIN_POLICY_ONCE)

    def _pin_satisfied(self, policy: int) -> bool:
        if policy == _PIN_POLICY_NEVER:
            return True
        if policy == _PIN_POLICY_ALWAYS:
            return self.pin_fresh
        return self.pin_verified

    def _sign(self, apdu: CommandAPDU, message: bytes | None) -> bytes:
        """GENERAL AUTHENTICATE's sign shape: `7C <len> 82 00 81 <len> <message>`, an
        empty '82' (the response placeholder) followed by the already-hashed message to
        sign -- `yubikit.piv.PivSession.sign`'s own `_pad_message` does the hashing and
        padding client-side, so what arrives here is exactly a P-256-sized (32-byte)
        digest, never the original message. Response mirrors the request's own template:
        `7C <len> 82 <len> <DER-encoded ECDSA signature>`."""
        key = self.keys.get(apdu.p2) if apdu.p2 in _KEY_REFERENCES else None
        if key is None:
            return response(b"", SW_INCORRECT_PARAMETERS)

        # Gate signing on PIN verification according to the slot's configured policy.
        policy = self._pin_policy(apdu.p2)
        if not self._pin_satisfied(policy):
            return response(b"", SW_SECURITY_NOT_SATISFIED)

        if message is None or len(message) != SHA256().digest_size:
            return response(b"", SW_INCORRECT_PARAMETERS)

        signature = key.sign(message, ec.ECDSA(utils.Prehashed(SHA256())))
        if policy == _PIN_POLICY_ALWAYS:
            self.pin_fresh = False
        return response(tlv(0x7C, tlv(0x82, signature)), SW_OK)

    def _key_agree(self, apdu: CommandAPDU, point: bytes) -> bytes:
        """GENERAL AUTHENTICATE's ECDH shape, used by `age-plugin-yubikey` to decrypt."""
        key = self.keys.get(apdu.p2) if apdu.p2 in _KEY_REFERENCES else None
        if key is None:
            return response(b"", SW_INCORRECT_PARAMETERS)

        # Gate key agreement on PIN verification according to the slot's configured policy.
        policy = self._pin_policy(apdu.p2)
        if not self._pin_satisfied(policy):
            return response(b"", SW_SECURITY_NOT_SATISFIED)

        try:
            peer_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), point
            )
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)

        shared_secret = key.exchange(ec.ECDH(), peer_public_key)
        if policy == _PIN_POLICY_ALWAYS:
            self.pin_fresh = False
        return response(tlv(0x7C, tlv(0x82, shared_secret)), SW_OK)

    def _reset_applet(self, apdu: CommandAPDU) -> bytes:
        if apdu.p1 != 0x00 or apdu.p2 != 0x00:
            return response(b"", SW_WRONG_P1P2)
        if not (self.pin.blocked() and self.puk.blocked()):
            return response(b"", SW_CONDITIONS_NOT_SATISFIED)
        self.reset()
        return response(b"", SW_OK)

    def _get_version(self, apdu: CommandAPDU) -> bytes:
        if apdu.p1 != 0x00 or apdu.p2 != 0x00:
            return response(b"", SW_WRONG_P1P2)
        return response(bytes(FIRMWARE), SW_OK)

    def _get_metadata(self, apdu: CommandAPDU) -> bytes:
        """Yubico GET METADATA, available without PIN or management authentication."""
        if apdu.p1 != 0 or apdu.data:
            return response(b"", SW_WRONG_P1P2)
        if apdu.p2 in (_KEY_REF_PIN, _KEY_REF_PUK):
            counter = self.pin if apdu.p2 == _KEY_REF_PIN else self.puk
            default = _DEFAULT_PIN if apdu.p2 == _KEY_REF_PIN else _DEFAULT_PUK
            return response(
                tlv(0x05, bytes([counter.value == default]))
                + tlv(0x06, bytes([counter.retry_limit, counter.retries_left])),
                SW_OK,
            )
        if apdu.p2 == _KEY_REF_MGMT:
            return response(
                tlv(0x01, bytes([self.management_algorithm]))
                + tlv(0x02, bytes([0, self.management_touch_policy]))
                + tlv(
                    0x05,
                    bytes(
                        [
                            self.management_algorithm == _ALGORITHM_TDES
                            and self.management_key == _DEFAULT_MANAGEMENT_KEY
                        ]
                    ),
                ),
                SW_OK,
            )
        key = self.keys.get(apdu.p2)
        if key is None:
            return response(b"", SW_KEY_REFERENCE_NOT_FOUND)
        pin = self._pin_policy(apdu.p2)
        touch = self.touch_policies.get(apdu.p2, _TOUCH_POLICY_DEFAULT)
        point = key.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )
        return response(
            tlv(0x01, bytes([_ALGORITHM_ECCP256]))
            + tlv(
                0x02,
                bytes(
                    [
                        pin,
                        touch or _TOUCH_POLICY_NEVER,
                    ]
                ),
            )
            + tlv(0x03, bytes([2 if apdu.p2 in self.imported_slots else 1]))
            + tlv(0x04, tlv(0x86, point)),
            SW_OK,
        )

    def _get_data(self, apdu: CommandAPDU) -> bytes:
        # GET DATA (INS 'CB'), P1/P2 '3F FF', section 3.1.2: request is `5C <len>
        # <object id>`. Unknown objects answer `6A 82` (file not found), which clients
        # such as `ykman` treat as "no data yet" for optional bookkeeping objects.
        if apdu.p1 != 0x3F or apdu.p2 != 0xFF:
            return response(b"", SW_WRONG_P1P2)
        try:
            entries = decode_tlv(apdu.data)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)
        if len(entries) != 1 or entries[0][0] != 0x5C:
            return response(b"", SW_INCORRECT_PARAMETERS)
        object_id = entries[0][1]
        if object_id == _OBJECT_IRIS:
            if not self.pin_verified:
                return response(b"", SW_SECURITY_NOT_SATISFIED)
            # Reading a PIN-protected object consumes single-use PIN_POLICY_ALWAYS freshness,
            # matching real YubiKey firmware (so clients must run PIN-always ECDH before Iris).
            self.pin_fresh = False
        stored = self.objects.get(object_id)
        if stored is None:
            return response(b"", SW_FILE_NOT_FOUND)
        if object_id == _OBJECT_DISCOVERY:
            # The Discovery Object is the one exception to the '53' wrapper: section
            # 3.1.2 has it answer with its own '7E' template directly.
            return response(stored, SW_OK)
        return response(tlv(0x53, stored), SW_OK)

    def _put_data(self, apdu: CommandAPDU) -> bytes:
        # PUT DATA (INS 'DB'), P1/P2 '3F FF': `5C <len> <object id> 53 <len> <data>`.
        if apdu.p1 != 0x3F or apdu.p2 != 0xFF:
            return response(b"", SW_WRONG_P1P2)
        if not self.management_key_authenticated:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        try:
            entries = decode_tlv(apdu.data)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)
        if len(entries) != 2 or entries[0][0] != 0x5C or entries[1][0] != 0x53:
            return response(b"", SW_INCORRECT_PARAMETERS)
        object_id, data = entries[0][1], entries[1][1]
        # Match YubiKey 5 PIV object constraints: 3-byte 5Fxxxx object IDs and 3052-byte max size.
        if len(object_id) != 3 or object_id[0] != 0x5F or len(data) > 3052:
            return response(b"", SW_INCORRECT_PARAMETERS)
        self.objects[object_id] = data
        return response(b"", SW_OK)

    def _set_management_key(self, apdu: CommandAPDU) -> bytes:
        # SET MANAGEMENT KEY (INS 'FF'): `<key type> 9B <len> <key>`, P1='FF',
        # P2='FF' (never), 'FE' (always), or 'FD' (cached).
        if apdu.p1 != 0xFF or apdu.p2 not in _MGMT_TOUCH_POLICIES:
            return response(b"", SW_WRONG_P1P2)
        if not self.management_key_authenticated:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        if len(apdu.data) < 3 or apdu.data[1] != _TAG_MANAGEMENT_KEY:
            return response(b"", SW_INCORRECT_PARAMETERS)
        key_type = apdu.data[0]
        expected_length = _MANAGEMENT_KEY_LENGTHS.get(key_type)
        if expected_length is None:
            return response(b"", SW_INCORRECT_PARAMETERS)
        length = apdu.data[2]
        key = apdu.data[3:]
        if length != expected_length or len(key) != expected_length:
            return response(b"", SW_INCORRECT_PARAMETERS)
        self.management_key = key
        self.management_algorithm = key_type
        self.management_touch_policy = _MGMT_TOUCH_POLICIES[apdu.p2]
        self._pending_witness = None
        return response(b"", SW_OK)

    def _generate_asymmetric_key_pair(self, apdu: CommandAPDU) -> bytes:
        # GENERATE ASYMMETRIC KEY PAIR (INS '47'): `AC <len> 80 01 <algorithm>`
        # with optional `AA 01 <pin_policy>` and `AB 01 <touch_policy>`.
        if apdu.p1 != 0x00 or apdu.p2 not in _KEY_REFERENCES:
            return response(b"", SW_INCORRECT_PARAMETERS)
        if not self.management_key_authenticated:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        parsed = _parse_generate_request(apdu.data)
        if parsed is None:
            return response(b"", SW_INCORRECT_PARAMETERS)
        algorithm, pin_policy, touch_policy = parsed
        if algorithm != _ALGORITHM_ECCP256:
            return response(b"", SW_INCORRECT_PARAMETERS)

        private_key = ec.generate_private_key(ec.SECP256R1())
        self.keys[apdu.p2] = private_key
        self.imported_slots.discard(apdu.p2)
        self.pin_policies[apdu.p2] = pin_policy
        self.touch_policies[apdu.p2] = touch_policy
        point = private_key.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )
        return response(tlv(0x7F49, tlv(0x86, point)), SW_OK)

    def _import_key(self, apdu: CommandAPDU) -> bytes:
        # Yubico's IMPORT KEY uses P1 for the algorithm, P2 for the slot, and a
        # '06'-tagged P-256 scalar. The optional 'AA'/'AB' tags carry PIN/touch policy.
        if apdu.p1 != _ALGORITHM_ECCP256 or apdu.p2 not in _KEY_REFERENCES:
            return response(b"", SW_INCORRECT_PARAMETERS)
        if not self.management_key_authenticated:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        try:
            entries = decode_tlv(apdu.data)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)
        fields = dict(entries)
        if (
            len(fields) != len(entries)
            or set(fields) - {0x06, _TAG_PIN_POLICY, _TAG_TOUCH_POLICY}
            or len(fields.get(0x06, b"")) != 32
            or any(
                len(fields[tag]) != 1
                for tag in (_TAG_PIN_POLICY, _TAG_TOUCH_POLICY)
                if tag in fields
            )
        ):
            return response(b"", SW_INCORRECT_PARAMETERS)
        pin_policy = fields.get(_TAG_PIN_POLICY, b"\x00")[0]
        touch_policy = fields.get(_TAG_TOUCH_POLICY, b"\x00")[0]
        if (
            pin_policy not in _VALID_PIN_POLICIES
            or touch_policy not in _VALID_TOUCH_POLICIES
        ):
            return response(b"", SW_INCORRECT_PARAMETERS)
        try:
            private_key = ec.derive_private_key(
                int.from_bytes(fields[0x06], "big"), ec.SECP256R1()
            )
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)
        self.keys[apdu.p2] = private_key
        self.imported_slots.add(apdu.p2)
        self.pin_policies[apdu.p2] = pin_policy
        self.touch_policies[apdu.p2] = touch_policy
        return response(b"", SW_OK)

    def _attest(self, apdu: CommandAPDU) -> bytes:
        """ATTEST (INS 'F9'): P1 names the slot to attest, P2 is '00'. The reply is a
        bare DER certificate over that slot's public key, signed by the attestation key
        -- no TLV wrapper, which is why clients test the first byte for '30'. Neither
        the PIN nor the management key gates it: a real applet attests what it already
        knows, and the caller learns nothing it could not read from the slot's own
        certificate. A slot holding no key cannot be attested, and neither can an
        imported one.
        """
        if apdu.p2 != 0x00 or apdu.p1 not in _KEY_REFERENCES:
            return response(b"", SW_INCORRECT_PARAMETERS)

        key = self.keys.get(apdu.p1)
        if key is None or apdu.p1 in self.imported_slots:
            return response(b"", SW_INCORRECT_PARAMETERS)

        return response(self._attestation_certificate(apdu.p1, key), SW_OK)

    def _attestation_certificate(
        self, slot: int, key: ec.EllipticCurvePrivateKey
    ) -> bytes:
        """The statement itself. A real one chains to Yubico's own roots; this one
        chains to nothing, so it carries provenance no further than the policies it
        reports -- which is the whole of what any client can read out of it."""
        pin_policy = self._pin_policy(slot)
        touch_policy = self.touch_policies.get(slot, _TOUCH_POLICY_DEFAULT)
        if touch_policy == _TOUCH_POLICY_DEFAULT:
            touch_policy = _TOUCH_POLICY_NEVER

        return (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name(
                    [
                        x509.NameAttribute(
                            NameOID.COMMON_NAME, f"YubiKey PIV Attestation {slot:02X}"
                        )
                    ]
                )
            )
            .issuer_name(
                x509.Name(
                    [x509.NameAttribute(NameOID.COMMON_NAME, "YubiKey PIV Attestation")]
                )
            )
            .public_key(key.public_key())
            .serial_number(slot)
            .not_valid_before(_ATTESTATION_NOT_BEFORE)
            .not_valid_after(_ATTESTATION_NOT_AFTER)
            .add_extension(
                x509.UnrecognizedExtension(
                    x509.ObjectIdentifier(_POLICY_EXTENSION_OID),
                    bytes([pin_policy, touch_policy]),
                ),
                critical=False,
            )
            .sign(self.attestation_key, SHA256())
            .public_bytes(Encoding.DER)
        )
