"""A PIV applet double: the subset `ykman piv access change-pin`/`change-puk`/
`change-management-key`, `ykman piv reset`, and key generation actually drive, and nothing
else.

APDU shapes verified against NIST SP 800-73-4 Part 2 ("Interfaces for Personal Identity
Verification -- Part 2: PIV Card Application Card Command Interface",
nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73-4.pdf), not against `ykman`'s
source:

- VERIFY (INS '20'), section 3.2.1 -- key reference '80' is the PIV Card Application PIN.
  Wrong data decrements the retry counter and returns '63 CX'; a zero counter is
  '69 83' ("Authentication method blocked").
- CHANGE REFERENCE DATA (INS '24'), section 3.2.2 -- key reference '80' (PIN) or '81'
  (PUK), Lc '10': current then new reference data, both 8 bytes, undelimited.
- RESET RETRY COUNTER (INS '2C'), section 3.2.3 -- key reference '80' only, Lc '10': the
  PUK followed by the new PIN. A zero PUK retry counter fails with '69 83' before the PUK
  is even compared, per the spec's ordering.
- GENERAL AUTHENTICATE (INS '87'), section 3.2.4 and Appendix A.2 -- the management key
  ('9B') mutual-authentication handshake this module's docstring on `des.py` explains
  ("Mutual Authentication of Client Application and PIV Card Application", Table 19):
  the client requests a witness (dynamic auth template '7C' containing an empty
  witness tag '80'), decrypts and returns it alongside its own challenge, and the card
  replies with the challenge encrypted under the same key -- verified against the spec's
  own worked example byte-for-byte, algorithm identifier '00' (3-key Triple DES-ECB).
- Reset (INS 'FB', P1/P2 '00'/'00') is proprietary to YubiKey's PIV applet, not SP
  800-73-4 -- verified against Yubico's own PIV APDU reference
  (docs.yubico.com/yesdk/users-manual/application-piv/apdu/reset-piv.html) since no NIST
  document defines it. It only succeeds once both the PIN's and the PUK's retry counters
  are at zero, which is the "reset destroys key material" claim this responder exists to
  let a test make.
- GET VERSION (INS 'FD', P1/P2 '00'/'00') is likewise proprietary, and precedes
  everything else `ykman` sends -- yubikit's `PivSession` connects by selecting PIV, then
  immediately sending this and gating every later proprietary feature (extended-length
  APDUs, management-key metadata, bio/attestation) on the version it gets back. See
  `_REPORTED_VERSION`'s own comment for why the value reported is deliberately old.
- Status words: '90 00' success, '63 CX' verification failed with X retries left, '69 83'
  authentication method / reference-data-change blocked, '69 82' security status not
  satisfied, '6A 80' incorrect parameter, all from section 3.2's response tables.
"""

from __future__ import annotations

from dataclasses import dataclass, field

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
    response,
    sw_retries_remaining,
)
from .des import triple_des_ecb_decrypt, triple_des_ecb_encrypt

_DEFAULT_PIN = b"123456\xff\xff"
_DEFAULT_PUK = b"12345678"
_DEFAULT_MANAGEMENT_KEY = bytes.fromhex(
    "010203040506070801020304050607080102030405060708"
)
_DEFAULT_RETRIES = 3

_KEY_REF_PIN = 0x80
_KEY_REF_PUK = 0x81
_KEY_REF_MGMT = 0x9B
_CRT_TO_SLOT = {0x9A: "auth", 0x9C: "sign", 0x9D: "keyMgmt", 0x9E: "cardAuth"}

# GET VERSION (INS 'FD') is proprietary to YubiKey's PIV applet, like reset -- every real
# client built against yubikit (`ykman` included) sends it immediately after SELECT,
# before anything else, to decide which further proprietary commands it is safe to try
# (extended-length APDUs from 4.3.0, management-key metadata from 5.3.0, bio/attestation
# features later still). Reporting a version below all of those gates keeps every other
# real command this responder doesn't model from ever being attempted, rather than this
# double having to also implement them; a version this low still accepts everything the
# task's own three claims need.
_REPORTED_VERSION = bytes([4, 0, 0])


def _pad(data: bytes) -> bytes:
    """Both the PIN and PUK are compared as fixed 8-byte fields, short values padded
    with 'FF' per SP 800-73-4 section 2.4.3."""
    return (data + b"\xff" * 8)[:8]


@dataclass
class _Counter:
    value: bytes
    retries_left: int = _DEFAULT_RETRIES

    def blocked(self) -> bool:
        return self.retries_left == 0

    def check(self, candidate: bytes) -> bool:
        if self.blocked():
            return False
        if _pad(candidate) == self.value:
            self.retries_left = _DEFAULT_RETRIES
            return True
        self.retries_left -= 1
        return False


@dataclass
class PIVApplet:
    pin: _Counter = field(default_factory=lambda: _Counter(_pad(_DEFAULT_PIN)))
    puk: _Counter = field(default_factory=lambda: _Counter(_pad(_DEFAULT_PUK)))
    management_key: bytes = _DEFAULT_MANAGEMENT_KEY
    pin_verified: bool = False
    management_key_authenticated: bool = False
    keys: dict[str, bool] = field(default_factory=dict)
    _pending_witness: bytes | None = None

    def reset(self) -> None:
        self.pin = _Counter(_pad(_DEFAULT_PIN))
        self.puk = _Counter(_pad(_DEFAULT_PUK))
        self.management_key = _DEFAULT_MANAGEMENT_KEY
        self.pin_verified = False
        self.management_key_authenticated = False
        self.keys = {}
        self._pending_witness = None

    def deselect(self) -> None:
        """What a real card actually does across a power cycle (ATR reset): PIN/PUK
        values, retry counters, and generated keys are non-volatile and survive; only
        session state (PIN verification, management-key authentication, an in-progress
        GENERAL AUTHENTICATE handshake) is cleared -- see `OpenPGPApplet.deselect()`'s
        own docstring for how this was found empirically, not reasoned out in advance."""
        self.pin_verified = False
        self.management_key_authenticated = False
        self._pending_witness = None

    def handle(self, apdu: CommandAPDU) -> bytes:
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
        if apdu.ins == 0x47:
            return self._generate_asymmetric_key_pair(apdu)
        if apdu.ins == 0xCB:
            return self._get_data(apdu)
        return response(b"", SW_INS_NOT_SUPPORTED)

    def _verify(self, apdu: CommandAPDU) -> bytes:
        if apdu.p1 != 0x00 or apdu.p2 != _KEY_REF_PIN:
            return response(b"", SW_WRONG_P1P2)
        if not apdu.data:
            if self.pin.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            if self.pin_verified:
                return response(b"", SW_OK)
            return response(b"", sw_retries_remaining(self.pin.retries_left))
        if self.pin.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        if self.pin.check(apdu.data):
            self.pin_verified = True
            return response(b"", SW_OK)
        self.pin_verified = False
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
            if counter.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            return response(b"", sw_retries_remaining(counter.retries_left))
        counter.value = _pad(new)
        if apdu.p2 == _KEY_REF_PIN:
            self.pin_verified = True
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
            if self.puk.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            return response(b"", sw_retries_remaining(self.puk.retries_left))
        self.pin = _Counter(_pad(new_pin))
        self.pin_verified = False
        return response(b"", SW_OK)

    def _general_authenticate(self, apdu: CommandAPDU) -> bytes:
        # Only the '9B' management-key mutual-authentication handshake (algorithm '00',
        # 3-key Triple DES-ECB) is modelled -- see the module docstring.
        if apdu.p1 != 0x00 or apdu.p2 != _KEY_REF_MGMT:
            return response(b"", SW_WRONG_P1P2)
        if apdu.data == b"\x7c\x02\x80\x00":
            # '7C 02 80 00': an empty witness request -- start the handshake.
            witness = bytes(
                range(1, 9)
            )  # deterministic, not secret: a double, not a CSPRNG
            self._pending_witness = witness
            encrypted = triple_des_ecb_encrypt(witness, self.management_key)
            body = b"\x7c\x0a\x80\x08" + encrypted
            return response(body, SW_OK)

        # '7C 16 80 08 <decrypted witness> 81 08 <client challenge> 82 00': the client's
        # reply plus its own challenge, per Table 19.
        if self._pending_witness is None or apdu.data[:4] != b"\x7c\x16\x80\x08":
            return response(b"", SW_CONDITIONS_NOT_SATISFIED)
        decrypted_witness = apdu.data[4:12]
        if apdu.data[12:14] != b"\x81\x08":
            return response(b"", SW_INCORRECT_PARAMETERS)
        challenge = apdu.data[14:22]
        witness = self._pending_witness
        self._pending_witness = None
        if decrypted_witness != witness:
            self.management_key_authenticated = False
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        self.management_key_authenticated = True
        encrypted_challenge = triple_des_ecb_encrypt(challenge, self.management_key)
        body = b"\x7c\x0a\x82\x08" + encrypted_challenge
        return response(body, SW_OK)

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
        return response(_REPORTED_VERSION, SW_OK)

    def _get_data(self, apdu: CommandAPDU) -> bytes:
        # GET DATA (INS 'CB'), P1/P2 '3F FF', section 3.1.2: every object `ykman`'s PIV
        # CLI probes for at session-start (pivman's own bookkeeping object, chuid,
        # discovery) is one this responder does not model, so this always reports the
        # object absent -- '6A 82', not '6D 00' -- which is exactly the status
        # `get_pivman_data`'s own `except ApduError` branch treats as "no data yet,
        # start blank" rather than an error worth surfacing.
        if apdu.p1 != 0x3F or apdu.p2 != 0xFF:
            return response(b"", SW_WRONG_P1P2)
        return response(b"", SW_FILE_NOT_FOUND)

    def _generate_asymmetric_key_pair(self, apdu: CommandAPDU) -> bytes:
        slot = _CRT_TO_SLOT.get(apdu.p2)
        if apdu.p1 != 0x00 or slot is None:
            return response(b"", SW_INCORRECT_PARAMETERS)
        if not self.management_key_authenticated:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        self.keys[slot] = True
        return response(bytes([0x7F, 0x49, 0x00]), SW_OK)
