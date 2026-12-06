"""An OpenPGP card 3.4 applet double supporting PIN, keygen/import, sign, and ECDH."""

from __future__ import annotations

from dataclasses import dataclass, field
from hmac import compare_digest
from typing import Union

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .apdu import (
    SW_AUTH_METHOD_BLOCKED,
    SW_CONDITIONS_NOT_SATISFIED,
    SW_FILE_NOT_FOUND,
    SW_INCORRECT_PARAMETERS,
    SW_INS_NOT_SUPPORTED,
    SW_OK,
    SW_SECURITY_NOT_SATISFIED,
    SW_WRONG_P1P2,
    CommandAPDU,
    decode_tlv,
    decode_tlv_lengths,
    response,
    sw_retries_remaining,
    tlv,
)
from .management import FIRMWARE

_DEFAULT_PW1 = b"123456"
_DEFAULT_PW3 = b"12345678"
_DEFAULT_RETRIES = 3

_P2_TO_PW = {0x81: "PW1", 0x82: "PW1", 0x83: "PW3"}
_CRT_TO_SLOT = {0xB6: "sig", 0xB8: "dec", 0xA4: "aut"}

_TAG_APPLICATION_IDENTIFIER = 0x4F
_TAG_APPLICATION_RELATED_DATA = 0x6E
_TAG_CARDHOLDER_RELATED_DATA = 0x0065
# Section 4.4.3.1 -- Cardholder Name, nested under Cardholder Related Data but also
# readable on its own. `scdaemon` reads it directly, immediately after '00 65', and
# treats a failure as fatal: without it the card is rejected outright and never reaches
# APPTYPE selection, so an unset name must answer OK-and-empty rather than refuse.
_TAG_CARDHOLDER_NAME = 0x005B
# The other two members of Cardholder Related Data, read directly and just as fatally:
# Language Preference and Sex (sections 4.4.3.1-4.4.3.2). Sex is a single ISO 5218 digit,
# for which '9' is "not applicable" -- the value an unpersonalised card carries, and an
# empty answer here is not obviously well-formed to a client expecting one byte.
_TAG_LANGUAGE_PREFERENCE = 0x5F2D
_TAG_SEX = 0x5F35
_SEX_NOT_APPLICABLE = b"9"
_TAG_LOGIN_DATA = 0x005E
_TAG_URL = 0x5F50
_TAG_SECURITY_SUPPORT_TEMPLATE = 0x007A
_TAG_DISCRETIONARY_DATA_OBJECTS = 0x73
_TAG_EXTENDED_CAPABILITIES = 0xC0
_TAG_PW_STATUS_BYTES = 0xC4
_TAG_HISTORICAL_BYTES = 0x5F52
_TAG_ALGORITHM_ATTRIBUTES = {0xC1: "sig", 0xC2: "dec", 0xC3: "aut"}

# Section 4.4.3.10/4.4.3.11 -- fingerprint ('C7'/'C8'/'C9') and key-generation-timestamp
# ('CE'/'CF'/'D0') DOs, one per slot. `openpgp-card`'s `keys::gen_key_set_metadata` PUT
# DATAs both unconditionally after GENERATE succeeds.
_TAG_FINGERPRINT = {0xC7: "sig", 0xC8: "dec", 0xC9: "aut"}
_TAG_GENERATION_TIME = {0xCE: "sig", 0xCF: "dec", 0xD0: "aut"}
_TAG_ALL_FINGERPRINTS = 0xC5
_TAG_CA_FINGERPRINTS = 0xC6
_TAG_ALL_GENERATION_TIMES = 0xCD
_FINGERPRINT_LENGTH = 20
_GENERATION_TIME_LENGTH = 4
_SLOTS = ("sig", "dec", "aut")

# Section 4.4.3.6: User Interaction Flag -- 'D6'/'D7'/'D8', one per sig/dec/aut slot.
_TAG_UIF = {0xD6: "sig", 0xD7: "dec", 0xD8: "aut"}
_TOUCH_POLICY_LENGTH = 2
_DEFAULT_TOUCH_POLICY = bytes([0x00, 0x00])
_FIXED_TOUCH_POLICIES = {0x02, 0x04}
_VALID_UIF_MODES = frozenset({0x00, 0x01, 0x02, 0x03, 0x04})
_VALID_UIF_FEATURES = frozenset({0x00, 0x20})

# Section 4.4.3.12: the PUT DATA (INS 'DB') key-import shape under P1/P2 '3F FF'.
_TAG_PUT_DATA_KEY_IMPORT = 0x3FFF
_TAG_EXTENDED_HEADER_LIST = 0x4D
_TAG_CARDHOLDER_PRIVATE_KEY_TEMPLATE = 0x7F48
_TAG_CONCATENATED_KEY_DATA = 0x5F48
_TAG_PRIVATE_SCALAR = 0x92

# Section 7.2.11 PSO: DECIPHER's ECDH shape: `A6 -> 7F49 -> 86 <peer public point>`.
_TAG_CIPHER = 0xA6
_TAG_PUBLIC_KEY_DO = 0x7F49
_TAG_EXTERNAL_PUBLIC_KEY = 0x86

# Section 4.4.3.7: Algorithm Attributes -- a 1-byte algorithm ID followed by a raw
# (untagged) curve OID for ECC algorithms (`oct admin generate --algo curve25519`).
_ALGO_ID_EDDSA = 0x16
_ALGO_ID_ECDH = 0x12
_OID_ED25519 = bytes.fromhex("2B06010401DA470F01")
_OID_X25519 = bytes.fromhex("2B060104019755010501")
_ALGORITHM_ATTRIBUTES_EDDSA = bytes([_ALGO_ID_EDDSA]) + _OID_ED25519
_ALGORITHM_ATTRIBUTES_ECDH = bytes([_ALGO_ID_ECDH]) + _OID_X25519
_DEFAULT_ALGORITHM_ATTRIBUTES = {
    "sig": _ALGORITHM_ATTRIBUTES_EDDSA,
    "dec": _ALGORITHM_ATTRIBUTES_ECDH,
    "aut": _ALGORITHM_ATTRIBUTES_EDDSA,
}
_EXPECTED_ALGORITHM_ATTRIBUTES = _DEFAULT_ALGORITHM_ATTRIBUTES

_PrivateKey = Union[ed25519.Ed25519PrivateKey, x25519.X25519PrivateKey]

# The `openpgp-card` crate reads Historical Bytes from Application Related Data (`6E`).
_HISTORICAL_BYTES = bytes.fromhex("0073000080059000")

# Section 4.4.3.5: a 10-byte flags/limits block that clients (`openpgp-card` / `oct`)
# read from Application Related Data's Discretionary Data Objects ('73'). Bit 0x04 enables
# Algorithm Attributes modification; all other capability bits stay clear.
_EXTENDED_CAPABILITIES = bytes([0x04]) + bytes(9)

# Section 4.4.3.6: PW Status Bytes ('C4'), a 7-byte block whose bytes 5-7 carry each
# PIN's live remaining retry count.
_PW_STATUS_VALIDITY = bytes([0x01])
_PW_MAX_LENGTHS = bytes([0x7F, 0x00, 0x7F])

# Section 4.2.1: RID 'D2 76 00 01 24' + application '01', a version, a manufacturer, a
# decimal-digit serial encoded as four BCD bytes, and RFU. Real YubiKeys report the
# same serial digits in `oct info` and `ykman list --serials`.
_AID = (
    bytes.fromhex("D276000124") + bytes([0x01]) + bytes.fromhex("0304F5F5123456780000")
)


def _unwrap_tlv_path(data: bytes, tags: tuple[int, ...]) -> bytes | None:
    current = data
    for expected_tag in tags:
        try:
            entries = decode_tlv(current)
        except ValueError:
            return None
        match = next((value for tag, value in entries if tag == expected_tag), None)
        if match is None:
            return None
        current = match
    return current


@dataclass
class _Password:
    value: bytes
    retries_left: int = _DEFAULT_RETRIES
    verified: set[int] = field(default_factory=set)
    retry_limit: int = _DEFAULT_RETRIES

    def blocked(self) -> bool:
        return self.retries_left == 0

    def check(self, candidate: bytes, mode: int) -> bool:
        if self.blocked():
            return False
        if compare_digest(candidate, self.value):
            self.retries_left = self.retry_limit
            self.verified.add(mode)
            return True
        self.retries_left -= 1
        self.verified.clear()
        return False


@dataclass
class OpenPGPApplet:
    """One card's OpenPGP applet state. Reset to factory values by `reset()`, which is
    what `factory-reset` and TERMINATE DF/ACTIVATE FILE both ultimately call -- not a
    power cycle (see `deselect()`, which is what that means for this applet)."""

    pw1: _Password = field(default_factory=lambda: _Password(_DEFAULT_PW1))
    pw3: _Password = field(default_factory=lambda: _Password(_DEFAULT_PW3))
    # Private keys minted by GENERATE or installed by key import, keyed by slot name.
    private_keys: dict[str, _PrivateKey] = field(default_factory=dict)
    algorithm_attributes: dict[str, bytes] = field(
        default_factory=lambda: dict(_DEFAULT_ALGORITHM_ATTRIBUTES)
    )
    # Per-slot fingerprint ('C7'-'C9') and generation-time ('CE'-'D0') DOs written by PUT DATA.
    fingerprints: dict[str, bytes] = field(default_factory=dict)
    generation_times: dict[str, bytes] = field(default_factory=dict)
    # Per-slot User Interaction Flag ('D6'/'D7'/'D8') last configured via PUT DATA.
    touch_policies: dict[str, bytes] = field(
        default_factory=lambda: {slot: _DEFAULT_TOUCH_POLICY for slot in _SLOTS}
    )
    signature_count: int = 0
    _terminated: bool = False

    @property
    def subkeys(self) -> dict[str, bool]:
        return {slot: True for slot in self.private_keys}

    def reset(self) -> None:
        self.pw1 = _Password(_DEFAULT_PW1)
        self.pw3 = _Password(_DEFAULT_PW3)
        self.private_keys = {}
        self.algorithm_attributes = dict(_DEFAULT_ALGORITHM_ATTRIBUTES)
        self.fingerprints = {}
        self.generation_times = {}
        self.touch_policies = {slot: _DEFAULT_TOUCH_POLICY for slot in _SLOTS}
        self.signature_count = 0
        self._terminated = False

    def deselect(self) -> None:
        """What a real card actually does across a power cycle (ATR reset): PIN/PUK
        values, retry counters, and subkeys are non-volatile and survive; only which
        password is currently verified is session state, and that is what a reset
        clears (confirmed by running two `oct pin set-admin` invocations across
        `pcscd` session resets)."""
        self.pw1.verified.clear()
        self.pw3.verified.clear()

    def handle(self, apdu: CommandAPDU) -> bytes:
        if self._terminated and apdu.ins != 0x44:
            return response(b"", SW_CONDITIONS_NOT_SATISFIED)
        if apdu.ins == 0xF1:
            # Yubico GET VERSION uses BCD bytes, unlike PIV's binary encoding.
            return response(
                bytes((part // 10 << 4) | part % 10 for part in FIRMWARE), SW_OK
            )
        if apdu.ins == 0xF2:
            if not self.pw3.verified:
                return response(b"", SW_SECURITY_NOT_SATISFIED)
            if apdu.p1 or apdu.p2 or len(apdu.data) != 3 or not all(apdu.data):
                return response(b"", SW_INCORRECT_PARAMETERS)
            self.pw1.retry_limit = self.pw1.retries_left = apdu.data[0]
            self.pw3.retry_limit = self.pw3.retries_left = apdu.data[2]
            # No reset code is installed by this bounded double. Its remaining
            # counter stays zero, as on a real card without a reset code.
            return response(b"", SW_OK)
        if apdu.ins == 0x20:
            return self._verify(apdu)
        if apdu.ins == 0x24:
            return self._change_reference_data(apdu)
        if apdu.ins == 0xE6:
            return self._terminate_df(apdu)
        if apdu.ins == 0x44:
            return self._activate_file(apdu)
        if apdu.ins == 0x47:
            return self._generate_asymmetric_key_pair(apdu)
        if apdu.ins == 0xCA:
            return self._get_data(apdu)
        if apdu.ins == 0xDA:
            if ((apdu.p1 << 8) | apdu.p2) == _TAG_PUT_DATA_KEY_IMPORT:
                return response(b"", SW_WRONG_P1P2)
            return self._put_data(apdu)
        if apdu.ins == 0xDB:
            # PUT DATA (Odd Instruction), section 7.2.8: reserved for `3F FF` key import.
            if ((apdu.p1 << 8) | apdu.p2) != _TAG_PUT_DATA_KEY_IMPORT:
                return response(b"", SW_WRONG_P1P2)
            return self._import_key(apdu)
        if apdu.ins == 0x2A:
            return self._perform_security_operation(apdu)
        return response(b"", SW_INS_NOT_SUPPORTED)

    def _pw_status_bytes(self) -> bytes:
        return (
            _PW_STATUS_VALIDITY
            + _PW_MAX_LENGTHS
            + bytes([self.pw1.retries_left, 0x00, self.pw3.retries_left])
        )

    def _get_data(self, apdu: CommandAPDU) -> bytes:
        tag = (apdu.p1 << 8) | apdu.p2
        if tag == _TAG_APPLICATION_RELATED_DATA:
            # Algorithm Attributes ('C1'/'C2'/'C3') must be nested inside '73' as well.
            algorithm_attribute_dos = b"".join(
                tlv(tag, self.algorithm_attributes[slot])
                for tag, slot in _TAG_ALGORITHM_ATTRIBUTES.items()
            )
            # 'C5'/'CD': all three fingerprints/generation-times concatenated in slot order.
            all_fingerprints = b"".join(
                self.fingerprints.get(slot, bytes(_FINGERPRINT_LENGTH))
                for slot in _SLOTS
            )
            all_generation_times = b"".join(
                self.generation_times.get(slot, bytes(_GENERATION_TIME_LENGTH))
                for slot in _SLOTS
            )
            # 'D6'/'D7'/'D8': User Interaction Flag, one per slot, always present.
            touch_policy_dos = b"".join(
                tlv(tag, self.touch_policies[slot]) for tag, slot in _TAG_UIF.items()
            )
            discretionary_data_objects = (
                tlv(_TAG_EXTENDED_CAPABILITIES, _EXTENDED_CAPABILITIES)
                + algorithm_attribute_dos
                + tlv(_TAG_PW_STATUS_BYTES, self._pw_status_bytes())
                + tlv(_TAG_ALL_FINGERPRINTS, all_fingerprints)
                + tlv(_TAG_CA_FINGERPRINTS, bytes(3 * _FINGERPRINT_LENGTH))
                + tlv(_TAG_ALL_GENERATION_TIMES, all_generation_times)
                + touch_policy_dos
            )
            application_related_data = (
                tlv(_TAG_APPLICATION_IDENTIFIER, _AID)
                + tlv(_TAG_HISTORICAL_BYTES, _HISTORICAL_BYTES)
                + tlv(_TAG_DISCRETIONARY_DATA_OBJECTS, discretionary_data_objects)
            )
            return response(
                tlv(_TAG_APPLICATION_RELATED_DATA, application_related_data), SW_OK
            )
        if tag == _TAG_CARDHOLDER_RELATED_DATA:
            # Section 4.4.2: Cardholder Related Data template read by `openpgp-card`.
            return response(tlv(_TAG_CARDHOLDER_RELATED_DATA, b""), SW_OK)
        if tag == _TAG_URL:
            # Section 4.4.3.4: certificate URL read unconditionally by `oct status`.
            return response(b"", SW_OK)
        if tag in (_TAG_CARDHOLDER_NAME, _TAG_LANGUAGE_PREFERENCE):
            # Unset, so the value itself is empty -- but the status word must be OK; see
            # the tag's own comment for what refusing it costs.
            return response(b"", SW_OK)
        if tag == _TAG_SEX:
            return response(_SEX_NOT_APPLICABLE, SW_OK)
        if tag == _TAG_LOGIN_DATA:
            # Section 4.4.3.3 -- also read unconditionally by 'oct status'; same
            # "never configured" answer.
            return response(b"", SW_OK)
        if tag == _TAG_SECURITY_SUPPORT_TEMPLATE:
            # Section 7.2.18/4.4.3.9 -- Security Support Template, a constructed DO
            # holding the 3-byte digital signature counter ('93').
            return response(
                tlv(
                    _TAG_SECURITY_SUPPORT_TEMPLATE,
                    tlv(0x93, self.signature_count.to_bytes(3, "big")),
                ),
                SW_OK,
            )
        if tag == _TAG_APPLICATION_IDENTIFIER:
            return response(_AID, SW_OK)
        if tag == _TAG_PW_STATUS_BYTES:
            # Section 7.2.6: 'C4' is also directly readable outside '73'.
            return response(self._pw_status_bytes(), SW_OK)
        slot = _TAG_ALGORITHM_ATTRIBUTES.get(tag)
        if slot is not None:
            return response(self.algorithm_attributes[slot], SW_OK)
        return response(b"", SW_FILE_NOT_FOUND)

    def _put_data(self, apdu: CommandAPDU) -> bytes:
        tag = (apdu.p1 << 8) | apdu.p2
        touch_policy_slot = _TAG_UIF.get(tag)
        if touch_policy_slot is not None:
            if not self.pw3.verified:
                return response(b"", SW_SECURITY_NOT_SATISFIED)
            if (
                len(apdu.data) != _TOUCH_POLICY_LENGTH
                or apdu.data[0] not in _VALID_UIF_MODES
                or apdu.data[1] not in _VALID_UIF_FEATURES
            ):
                return response(b"", SW_INCORRECT_PARAMETERS)
            current = self.touch_policies[touch_policy_slot]
            if current[0] in _FIXED_TOUCH_POLICIES and apdu.data != current:
                return response(b"", SW_CONDITIONS_NOT_SATISFIED)
            self.touch_policies[touch_policy_slot] = apdu.data
            return response(b"", SW_OK)
        fingerprint_slot = _TAG_FINGERPRINT.get(tag)
        if fingerprint_slot is not None:
            if not self.pw3.verified:
                return response(b"", SW_SECURITY_NOT_SATISFIED)
            if len(apdu.data) != _FINGERPRINT_LENGTH:
                return response(b"", SW_INCORRECT_PARAMETERS)
            self.fingerprints[fingerprint_slot] = apdu.data
            return response(b"", SW_OK)
        generation_time_slot = _TAG_GENERATION_TIME.get(tag)
        if generation_time_slot is not None:
            if not self.pw3.verified:
                return response(b"", SW_SECURITY_NOT_SATISFIED)
            if len(apdu.data) != _GENERATION_TIME_LENGTH:
                return response(b"", SW_INCORRECT_PARAMETERS)
            self.generation_times[generation_time_slot] = apdu.data
            return response(b"", SW_OK)
        slot = _TAG_ALGORITHM_ATTRIBUTES.get(tag)
        if slot is None:
            return response(b"", SW_FILE_NOT_FOUND)
        if not self.pw3.verified:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        if apdu.data != _EXPECTED_ALGORITHM_ATTRIBUTES[slot]:
            # Only the slot's matching Curve25519 algorithm attributes are accepted.
            return response(b"", SW_INCORRECT_PARAMETERS)
        self.algorithm_attributes[slot] = apdu.data
        return response(b"", SW_OK)

    def _import_key(self, apdu: CommandAPDU) -> bytes:
        if not self.pw3.verified:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        try:
            outer = decode_tlv(apdu.data)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)
        header = next(
            (value for tag, value in outer if tag == _TAG_EXTENDED_HEADER_LIST), None
        )
        if header is None:
            return response(b"", SW_INCORRECT_PARAMETERS)
        try:
            inner = decode_tlv(header)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)

        slot = None
        template = None
        concatenated = None
        for tag, value in inner:
            if tag in _CRT_TO_SLOT:
                slot = _CRT_TO_SLOT[tag]
            elif tag == _TAG_CARDHOLDER_PRIVATE_KEY_TEMPLATE:
                template = value
            elif tag == _TAG_CONCATENATED_KEY_DATA:
                concatenated = value
            # Ignore optional auxiliary components such as public key ('99').

        if slot is None or template is None or concatenated is None:
            return response(b"", SW_INCORRECT_PARAMETERS)

        try:
            lengths = decode_tlv_lengths(template)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)

        components: dict[int, bytes] = {}
        offset = 0
        for component_tag, length in lengths:
            components[component_tag] = concatenated[offset : offset + length]
            offset += length

        if offset != len(concatenated):
            return response(b"", SW_INCORRECT_PARAMETERS)

        scalar = components.get(_TAG_PRIVATE_SCALAR)
        if not scalar:
            return response(b"", SW_INCORRECT_PARAMETERS)

        algorithm_id = self.algorithm_attributes[slot][0]
        try:
            if algorithm_id == _ALGO_ID_EDDSA:
                private_key: _PrivateKey = ed25519.Ed25519PrivateKey.from_private_bytes(
                    scalar
                )
            elif algorithm_id == _ALGO_ID_ECDH:
                # X25519 scalars arrive byte-reversed in OpenPGP key import wire format.
                private_key = x25519.X25519PrivateKey.from_private_bytes(scalar[::-1])
            else:
                # Unreachable while `_put_data` enforces Curve25519 attributes.
                return response(b"", SW_INCORRECT_PARAMETERS)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)

        self.private_keys[slot] = private_key
        return response(b"", SW_OK)

    def _pw_for(self, p2: int) -> _Password | None:
        name = _P2_TO_PW.get(p2)
        if name is None:
            return None
        return self.pw1 if name == "PW1" else self.pw3

    def _verify(self, apdu: CommandAPDU) -> bytes:
        pw = self._pw_for(apdu.p2)
        if pw is None:
            return response(b"", SW_WRONG_P1P2)
        if apdu.p1 == 0xFF:
            pw.verified.discard(apdu.p2)
            return response(b"", SW_OK)
        if apdu.p1 != 0x00:
            return response(b"", SW_WRONG_P1P2)
        if not apdu.data:
            if pw.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            if apdu.p2 in pw.verified:
                return response(b"", SW_OK)
            return response(b"", sw_retries_remaining(pw.retries_left))
        if pw.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        if pw.check(apdu.data, apdu.p2):
            return response(b"", SW_OK)
        if pw.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        return response(b"", sw_retries_remaining(pw.retries_left))

    def _change_reference_data(self, apdu: CommandAPDU) -> bytes:
        pw = self._pw_for(apdu.p2)
        if apdu.p1 != 0x00 or pw is None or apdu.p2 == 0x82:
            return response(b"", SW_WRONG_P1P2)
        if pw.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        minimum = 8 if apdu.p2 == 0x83 else 6
        if len(apdu.data) < minimum:
            return response(b"", SW_INCORRECT_PARAMETERS)
        old_len = len(pw.value)
        if len(apdu.data) < old_len or not compare_digest(
            apdu.data[:old_len], pw.value
        ):
            pw.retries_left -= 1
            pw.verified.clear()
            if pw.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            return response(b"", sw_retries_remaining(pw.retries_left))
        new = apdu.data[old_len:]
        if not minimum <= len(new) <= 0x7F:
            return response(b"", SW_INCORRECT_PARAMETERS)
        pw.value = new
        pw.retries_left = pw.retry_limit
        pw.verified = {apdu.p2}
        return response(b"", SW_OK)

    def _terminate_df(self, apdu: CommandAPDU) -> bytes:
        # Section 7.2.16: allowed after PW3 verification, or once PW3 is blocked.
        if not (self.pw3.verified or self.pw3.blocked()):
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        self._terminated = True
        return response(b"", SW_OK)

    def _activate_file(self, apdu: CommandAPDU) -> bytes:
        # Section 7.2.17: no-op unless terminated, in which case it factory-resets.
        if self._terminated:
            self.reset()
        return response(b"", SW_OK)

    def _generate_asymmetric_key_pair(self, apdu: CommandAPDU) -> bytes:
        if apdu.p1 not in (0x80, 0x81) or len(apdu.data) < 1:
            return response(b"", SW_INCORRECT_PARAMETERS)
        slot = _CRT_TO_SLOT.get(apdu.data[0])
        if slot is None:
            return response(b"", SW_INCORRECT_PARAMETERS)
        if apdu.p1 == 0x81:
            # Section 7.2.10: P1 '81' reads back the public key of an existing slot.
            private_key = self.private_keys.get(slot)
            if private_key is None:
                return response(b"", SW_INCORRECT_PARAMETERS)
            public_key = private_key.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw
            )
            return response(tlv(0x7F49, tlv(0x86, public_key)), SW_OK)
        if not self.pw3.verified:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        algorithm_id = self.algorithm_attributes[slot][0]
        if algorithm_id == _ALGO_ID_EDDSA:
            private_key: _PrivateKey = ed25519.Ed25519PrivateKey.generate()
        elif algorithm_id == _ALGO_ID_ECDH:
            private_key = x25519.X25519PrivateKey.generate()
        else:
            # Unreachable while `_put_data` enforces Curve25519 attributes.
            return response(b"", SW_INCORRECT_PARAMETERS)
        self.private_keys[slot] = private_key
        public_key = private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        return response(tlv(0x7F49, tlv(0x86, public_key)), SW_OK)

    def _perform_security_operation(self, apdu: CommandAPDU) -> bytes:
        if apdu.p1 == 0x80 and apdu.p2 == 0x86:
            return self._decipher(apdu)
        # PSO: COMPUTE DIGITAL SIGNATURE uses INS '2A', P1 '9E', P2 '9A'.
        if apdu.p1 != 0x9E or apdu.p2 != 0x9A:
            return response(b"", SW_WRONG_P1P2)
        if 0x81 not in self.pw1.verified:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        private_key = self.private_keys.get("sig")
        if not isinstance(private_key, ed25519.Ed25519PrivateKey):
            return response(b"", SW_CONDITIONS_NOT_SATISFIED)
        # PW1 mode 81 stays verified for repeated signatures in the session.
        self.signature_count = (self.signature_count + 1) & 0xFFFFFF
        return response(private_key.sign(apdu.data), SW_OK)

    def _decipher(self, apdu: CommandAPDU) -> bytes:
        # PSO: DECIPHER (P1 '80' P2 '86'), section 7.2.11, requires PW1 mode 82.
        if 0x82 not in self.pw1.verified:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        external_public_key = _unwrap_tlv_path(
            apdu.data, (_TAG_CIPHER, _TAG_PUBLIC_KEY_DO, _TAG_EXTERNAL_PUBLIC_KEY)
        )
        if external_public_key is None:
            return response(b"", SW_INCORRECT_PARAMETERS)
        private_key = self.private_keys.get("dec")
        if not isinstance(private_key, x25519.X25519PrivateKey):
            return response(b"", SW_CONDITIONS_NOT_SATISFIED)
        try:
            peer_public_key = x25519.X25519PublicKey.from_public_bytes(
                external_public_key
            )
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)
        # Return only the raw shared secret ("partial decrypt" per OpenPGP 3.4).
        shared_secret = private_key.exchange(peer_public_key)
        return response(shared_secret, SW_OK)
