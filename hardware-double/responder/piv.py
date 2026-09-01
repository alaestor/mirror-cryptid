"""A PIV applet double: the subset `ykman piv access change-pin`/`change-puk`/
`change-management-key`, `ykman piv reset`, and key generation actually drive, and nothing
else.

Since [ADR-0074](../../docs/adr/0074-the-double-may-depend-on-a-real-crypto-library.md),
GENERATE ASYMMETRIC KEY PAIR mints a real P-256 key via `cryptography`
(`ec.generate_private_key`), and GENERAL AUTHENTICATE can sign with it -- both under
[ADR-0072](../../docs/adr/0072-the-double-implements-p-256-and-never-handles-real-material.md)'s
still-standing guardrails: the private key never leaves `PIVApplet.keys`, this module is
never importable from `src/cryptid/`, and every key it produces belongs to a simulated card
that exists for the length of one test -- never real material, and never asked to be.

> [!CAUTION]
> The keys this module generates and signs with are for a simulated card that exists for
> the length of one test. This code lives only under `hardware-double/`, never
> `src/cryptid/`, and must never be given real key material.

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
  own worked example byte-for-byte, algorithm identifier '00' (3-key Triple DES-ECB). A
  second shape, P1 '11' (ECCP256) and P2 a key-reference slot, is a raw ECDSA sign over
  the request's own '81'-tagged message -- confirmed against
  `yubikit.piv.PivSession._use_private_key`'s request shape, not the spec's more general
  template, since RSA/decrypt are not modelled. The sign shape is gated on
  `pin_verified`, scoped by the slot's own PIN policy (`_TAG_PIN_POLICY`, read back from
  GENERATE's request and stored per key reference): `NEVER` signs unconditionally,
  `ONCE`/`DEFAULT` need one prior VERIFY that then survives the sign (session-scoped, same
  as `pin_verified` everywhere else), and `ALWAYS` clears the cache immediately after a
  successful sign so the next one needs its own VERIFY -- mirroring a real PIV chip's own
  per-policy cache scope, not modelled at all before this. A third shape, distinguished
  from the sign shape only by its request's own inner tag (`85` not `81`), is ECDH key
  agreement -- `age`'s decrypt path against a PIV-landed `age-plugin-yubikey` identity,
  confirmed against `yubikit.piv.PivSession.calculate_secret`'s own request shape, real
  ECDH via `cryptography`'s `ec.ECDH()` per ADR-0074, gated on `pin_verified`/the slot's
  policy the same way the sign shape is.
- GENERATE ASYMMETRIC KEY PAIR (INS '47'), section 3.2.5 -- P2 is the key-reference slot,
  data is `AC <len> 80 01 <algorithm>`, optionally followed by `AA 01 <pin policy>`
  (`_TAG_PIN_POLICY`, Yubico's own extension, not SP 800-73-4's); only algorithm '11'
  (ECCP256) is implemented (ADR-0072). Requires management-key authentication, like a real
  card. Any of the four
  standard key references ('9A'/'9C'/'9D'/'9E') or the twenty "retired" ones ('82'-'95')
  is accepted (`_KEY_REFERENCES`) -- `age-plugin-yubikey` discovers identities by
  scanning exactly the retired range (`yubikit.piv.SLOT`'s own `RETIRED1`..`RETIRED20`),
  found empirically driving a real `ykman piv keys generate ... 82` against an earlier
  version of this responder that only recognised the four standard slots.
- GET/PUT DATA (INS 'CB'/'DB'), section 3.1.2, P1/P2 always '3F FF' -- generic object
  storage keyed by the request's own '5C'-tagged object ID, so `ykman piv certificates
  generate`'s self-signed certificate (opaque to this responder) round-trips. PUT DATA
  requires management-key authentication; GET DATA does not, matching a real card's own
  distinction between administering the card and reading a certificate off it.
- SET MANAGEMENT KEY (INS 'FF') is proprietary to YubiKey's PIV applet, not SP 800-73-4 --
  the *write-a-new-management-key* half, distinct from GENERAL AUTHENTICATE's '9B' handshake
  above (the *authenticate-with-the-current-one* half). Verified against
  `yubikit.piv.PivSession.set_management_key`'s own source, not `--help`: `<key type> 9B
  <len> <key>`, P1 'FF', P2 'FF'/'FE' (touch policy, not modelled). Only TDES (type '03',
  24 bytes) is accepted, the only type this double's own default key or callers use. Gated
  on `management_key_authenticated`, like PUT DATA/GENERATE. `age-plugin-yubikey
  --generate`'s own management-key migration is what needs this -- found empirically
  chasing a `SW=6A80` before this instruction existed here at all.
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

from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.hashes import SHA256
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
    decode_ber_length,
    response,
    sw_retries_remaining,
    tlv,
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
# The four standard PIV key references plus all twenty "retired" ones ('82'-'95') --
# `age-plugin-yubikey` discovers identities by scanning exactly this retired range
# (`yubikit.piv.SLOT`'s own `RETIRED1`..`RETIRED20`, confirmed against
# `key::manage`/`key::list_slots` in `age-plugin-yubikey`'s own `src/key.rs`, not
# `--help`, which never enumerates them), so this responder has to accept a GENERATE/sign
# on any of them, not only the four `yubikit` names symbolically -- there is nothing
# semantically distinct about a retired slot's own key reference, it is simply a
# reference this responder had never been asked to model before. `self.keys`/
# `self.objects`' certificate object IDs are both keyed by this same raw byte rather
# than a friendly per-slot name, since there are two dozen of them and no reason to
# invent names the real card doesn't have either.
_KEY_REFERENCES = frozenset(
    {0x9A, 0x9C, 0x9D, 0x9E} | {slot for slot in range(0x82, 0x96)}
)

# SP 800-73-4's algorithm identifier for three-key Triple DES, the only management-key
# algorithm this double models. `yubikit.piv.PivSession.authenticate` sends this as P1
# rather than '00' -- confirmed empirically against real `ykman piv access
# change-management-key`/key generation through the double, not `--help` or the spec
# read in isolation; the double's own unit tests still exercise '00' too, so both are
# accepted rather than narrowing to only what `ykman` happens to send today.
_ALGORITHM_TDES = 0x03

# docs/adr/0072 (guardrails) + docs/adr/0074 (real dependency permitted): the only
# algorithm this double ever generates. SP 800-73-4's own algorithm identifier for it,
# reused as `yubikit.piv.KEY_TYPE.ECCP256`'s wire value too (confirmed against
# `yubikit/piv.py`'s own `generate_key`/`_parse_device_public_key`, not `--help`, since
# `ykman` has none for this).
_ALGORITHM_ECCP256 = 0x11

# SET MANAGEMENT KEY (INS 'FF', proprietary to YubiKey's PIV applet -- not SP 800-73-4,
# which only ever authenticates against '9B' via GENERAL AUTHENTICATE, never writes a new
# one): confirmed against `yubikit.piv.PivSession.set_management_key`'s own source, not
# `--help`. Request is `<key type> 9B <len> <key>`, P1 always 'FF', P2 'FF' (no touch) or
# 'FE' (touch required) -- this responder does not model touch policy for the management
# key itself (nothing here can simulate a physical touch), so P2 is accepted but not
# otherwise distinguished, the same stance `_generate_asymmetric_key_pair` already takes
# towards touch policy. `MANAGEMENT_KEY_TYPE`'s own wire values and key lengths, read back
# from `yubikit.piv.MANAGEMENT_KEY_TYPE` directly (`nix develop -c python3`): TDES ('03',
# 24 bytes) is the only one this responder's own default key uses or needs to accept --
# AES128/192/256 ('08'/'0A'/'0C') exist on real >=5.4.0 hardware but nothing this double's
# own callers (`ykman`, `age-plugin-yubikey`) exercises asks for them, so only TDES is
# validated; an unrecognised type or a key of the wrong length for it is `SW_INCORRECT_
# PARAMETERS`, matching `set_management_key`'s own `ValueError` for a length mismatch.
_TAG_MANAGEMENT_KEY = 0x9B
_MANAGEMENT_KEY_TYPE_TDES = 0x03
_MANAGEMENT_KEY_LENGTHS = {_MANAGEMENT_KEY_TYPE_TDES: 24}

# TAG_PIN_POLICY ('AA') and its values -- both confirmed against `yubikit.piv`'s own
# `PIN_POLICY` IntEnum, not `--help`, since `ykman piv keys generate --help` names the
# policies but not their wire values. Only `NEVER`/`ONCE`/`ALWAYS` are meaningful here:
# `MATCH_ONCE`/`MATCH_ALWAYS` are the biometric variants, unreachable since this responder
# never claims bio support (`_REPORTED_VERSION`), and `DEFAULT` (the wire value when the
# caller omits the tag entirely) is treated the same as `ONCE`, matching a real card's own
# firmware default.
_TAG_PIN_POLICY = 0xAA
_PIN_POLICY_DEFAULT = 0x00
_PIN_POLICY_NEVER = 0x01
_PIN_POLICY_ONCE = 0x02
_PIN_POLICY_ALWAYS = 0x03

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


def _unpack_object_id(
    data: bytes, return_rest: bool = False
) -> bytes | None | tuple[bytes | None, bytes]:
    """`5C <len> <object id>`, GET/PUT DATA's own way of naming the object -- the ID
    itself is opaque to this responder (see `PIVApplet.objects`'s own docstring)."""
    if len(data) < 2 or data[0] != 0x5C:
        return (None, b"") if return_rest else None
    object_id = data[2 : 2 + data[1]]
    if len(object_id) != data[1]:
        return (None, b"") if return_rest else None
    if return_rest:
        return object_id, data[2 + data[1] :]
    return object_id


def _unpack_generate_algorithm(data: bytes) -> int | None:
    """`AC <len> 80 01 <algorithm>`, GENERATE ASYMMETRIC KEY PAIR's own request body."""
    if len(data) < 2 or data[0] != 0xAC:
        return None
    inner = data[2 : 2 + data[1]]
    if len(inner) < 3 or inner[0] != 0x80 or inner[1] != 0x01:
        return None
    return inner[2]


def _is_key_agreement_request(data: bytes) -> bool:
    """Distinguishes GENERAL AUTHENTICATE's two ECCP256 request shapes -- both
    `7C <len> 82 00 <tag> <len> <value>`, differing only in whether `<tag>` is `81`
    (a sign's already-hashed message, `_sign`) or `85` (`_key_agree`'s peer public-key
    point, `yubikit.piv.PivSession.calculate_secret`'s own `TAG_AUTH_EXPONENTIATION`).
    Malformed requests fall through to `_sign`, which repeats and reports the same
    parse failure `_key_agree` would."""
    if len(data) < 2 or data[0] != 0x7C:
        return False
    inner = data[2 : 2 + data[1]]
    if len(inner) < 2 or inner[0] != 0x82:
        return False
    rest = inner[2 + inner[1] :]
    return len(rest) >= 1 and rest[0] == 0x85


def _unpack_generate_pin_policy(data: bytes) -> int:
    """The same `AC`-wrapped body, scanned for an optional trailing `AA 01 <policy>`
    tag -- short-form single-byte TLVs only, which is all `ykman piv keys generate
    --pin-policy` ever sends (`_TAG_PIN_POLICY`'s own docstring). Absent, defaults to
    `_PIN_POLICY_DEFAULT`, a real card's own behaviour when the caller omits the tag."""
    if len(data) < 2 or data[0] != 0xAC:
        return _PIN_POLICY_DEFAULT
    inner = data[2 : 2 + data[1]]
    offset = 3  # past '80 01 <algorithm>'
    while offset + 1 < len(inner):
        tag, length = inner[offset], inner[offset + 1]
        value = inner[offset + 2 : offset + 2 + length]
        if tag == _TAG_PIN_POLICY and length == 1:
            return value[0]
        offset += 2 + length
    return _PIN_POLICY_DEFAULT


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
    # Real EC private keys (ADR-0074), keyed by the raw key-reference byte (P2 on both
    # GENERATE and GENERAL AUTHENTICATE's sign shape -- `_KEY_REFERENCES`, the four
    # standard slots plus all twenty retired ones) -- never exported off this object;
    # only the public point (GENERATE's own response) and signatures ever leave it, the
    # same shape a real card's own key isolation takes.
    keys: dict[int, ec.EllipticCurvePrivateKey] = field(default_factory=dict)
    # The PIN policy each key was generated under (`_TAG_PIN_POLICY`), keyed the same way
    # as `keys` -- non-volatile like the key itself, per SP 800-73-4's own "once set,
    # cannot be changed" rule; a slot absent here (never generated, or generated before
    # this responder modelled the tag at all) is treated as `_PIN_POLICY_DEFAULT`.
    pin_policies: dict[int, int] = field(default_factory=dict)
    # PUT DATA/GET DATA objects (SP 800-73-4 section 3.1.2), keyed by the raw object ID
    # bytes carried in tag '5C' -- generic blob storage, not certificate-shaped, since
    # nothing here needs to parse what a client stores (`ykman piv certificates
    # generate`'s self-signed X.509 cert is opaque to this responder, same as the
    # OpenPGP applet's own read-without-understanding stance elsewhere in this module).
    objects: dict[bytes, bytes] = field(default_factory=dict)
    _pending_witness: bytes | None = None

    def reset(self) -> None:
        self.pin = _Counter(_pad(_DEFAULT_PIN))
        self.puk = _Counter(_pad(_DEFAULT_PUK))
        self.management_key = _DEFAULT_MANAGEMENT_KEY
        self.pin_verified = False
        self.management_key_authenticated = False
        self.keys = {}
        self.pin_policies = {}
        self.objects = {}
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
        if apdu.ins == 0xDB:
            return self._put_data(apdu)
        if apdu.ins == 0xFF:
            return self._set_management_key(apdu)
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
        # Two shapes: the '9B' management-key mutual-authentication handshake (algorithm
        # '00', 3-key Triple DES-ECB), and -- since ADR-0074 -- a raw ECDSA sign over one
        # of the generated slots, P1 the algorithm reference and P2 the key reference,
        # confirmed against `yubikit.piv.PivSession._use_private_key`'s own request shape
        # rather than the NIST spec's more general template, since the double never
        # implements the RSA/decrypt/key-agreement variants of this instruction.
        if apdu.p1 == _ALGORITHM_ECCP256:
            if _is_key_agreement_request(apdu.data):
                return self._key_agree(apdu)
            return self._sign(apdu)
        if apdu.p1 not in (0x00, _ALGORITHM_TDES) or apdu.p2 != _KEY_REF_MGMT:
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

        # '7C <len> 80 08 <decrypted witness> 81 08 <client challenge>', optionally
        # trailed by an empty '82 00' response placeholder per Table 19 -- `yubikit.piv`
        # omits that trailer entirely (confirmed empirically against real `ykman`, not
        # assumed from the spec), so the outer length is not fixed at '16' the way the
        # spec's own worked example has it.
        if (
            self._pending_witness is None
            or len(apdu.data) < 4
            or apdu.data[0] != 0x7C
            or apdu.data[2:4] != b"\x80\x08"
        ):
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

    def _sign(self, apdu: CommandAPDU) -> bytes:
        """GENERAL AUTHENTICATE's sign shape: `7C <len> 82 00 81 <len> <message>`, an
        empty '82' (the response placeholder) followed by the already-hashed message to
        sign -- `yubikit.piv.PivSession.sign`'s own `_pad_message` does the hashing and
        padding client-side, so what arrives here is exactly a P-256-sized (32-byte)
        digest, never the original message. Response mirrors the request's own template:
        `7C <len> 82 <len> <DER-encoded ECDSA signature>`."""
        key = self.keys.get(apdu.p2) if apdu.p2 in _KEY_REFERENCES else None
        if key is None:
            return response(b"", SW_INCORRECT_PARAMETERS)

        # A real card gates the sign itself on PIN verification, scoped by the policy the
        # key was generated under (`_generate_asymmetric_key_pair`'s own `AA` tag) --
        # `NEVER` needs nothing, `ONCE`/`DEFAULT` need one prior VERIFY per session
        # (`self.pin_verified` already is session-scoped: cleared on `deselect`, not on
        # `reset` of the counter alone), and `ALWAYS` needs a fresh VERIFY per sign, so the
        # cache is spent immediately below rather than left for the next command.
        policy = self.pin_policies.get(apdu.p2, _PIN_POLICY_DEFAULT)
        if policy != _PIN_POLICY_NEVER and not self.pin_verified:
            return response(b"", SW_SECURITY_NOT_SATISFIED)

        body = apdu.data
        if len(body) < 2 or body[0] != 0x7C:
            return response(b"", SW_INCORRECT_PARAMETERS)
        inner = body[2 : 2 + body[1]]
        if len(inner) < 2 or inner[0] != 0x82:
            return response(b"", SW_INCORRECT_PARAMETERS)
        rest = inner[2 + inner[1] :]
        if len(rest) < 2 or rest[0] != 0x81:
            return response(b"", SW_INCORRECT_PARAMETERS)
        message = rest[2 : 2 + rest[1]]
        if len(message) != rest[1]:
            return response(b"", SW_INCORRECT_PARAMETERS)

        signature = key.sign(message, ec.ECDSA(utils.Prehashed(SHA256())))
        if policy == _PIN_POLICY_ALWAYS:
            self.pin_verified = False
        return response(tlv(0x7C, tlv(0x82, signature)), SW_OK)

    def _key_agree(self, apdu: CommandAPDU) -> bytes:
        """GENERAL AUTHENTICATE's ECDH shape, `age`'s decrypt path against a
        PIV-landed `age-plugin-yubikey` identity: `7C <len> 82 00 85 <len> <peer
        public-key point>` -- confirmed against
        `yubikit.piv.PivSession.calculate_secret`/`_use_private_key`'s own request
        shape (`TAG_AUTH_EXPONENTIATION` '85', not `_sign`'s '81'), not the NIST spec's
        more general template. Real ECDH via `cryptography`'s `ec.ECDH()`
        (`private_key.exchange`), per ADR-0074. Response mirrors the request's own
        template like `_sign`'s does: `7C <len> 82 <len> <shared secret>` -- the shared
        secret's raw x-coordinate, not a KDF-derived key; `age-plugin-yubikey` itself
        does the HKDF step client-side, the same division of labour a real card has."""
        key = self.keys.get(apdu.p2) if apdu.p2 in _KEY_REFERENCES else None
        if key is None:
            return response(b"", SW_INCORRECT_PARAMETERS)

        # Same PIN gate as `_sign`'s own, and the same reasoning for it: a real card
        # gates key agreement on PIN verification exactly like signing, scoped by the
        # same per-slot policy `_generate_asymmetric_key_pair` recorded.
        policy = self.pin_policies.get(apdu.p2, _PIN_POLICY_DEFAULT)
        if policy != _PIN_POLICY_NEVER and not self.pin_verified:
            return response(b"", SW_SECURITY_NOT_SATISFIED)

        body = apdu.data
        if len(body) < 2 or body[0] != 0x7C:
            return response(b"", SW_INCORRECT_PARAMETERS)
        inner = body[2 : 2 + body[1]]
        if len(inner) < 2 or inner[0] != 0x82:
            return response(b"", SW_INCORRECT_PARAMETERS)
        rest = inner[2 + inner[1] :]
        if len(rest) < 2 or rest[0] != 0x85:
            return response(b"", SW_INCORRECT_PARAMETERS)
        point = rest[2 : 2 + rest[1]]
        if len(point) != rest[1]:
            return response(b"", SW_INCORRECT_PARAMETERS)

        try:
            peer_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), point
            )
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)

        shared_secret = key.exchange(ec.ECDH(), peer_public_key)
        if policy == _PIN_POLICY_ALWAYS:
            self.pin_verified = False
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
        return response(_REPORTED_VERSION, SW_OK)

    def _get_data(self, apdu: CommandAPDU) -> bytes:
        # GET DATA (INS 'CB'), P1/P2 '3F FF', section 3.1.2: request is `5C <len>
        # <object id>`. Most objects `ykman`'s PIV CLI probes for at session-start
        # (pivman's own bookkeeping object, chuid, discovery) are ones this responder
        # never had anything written to -- reported absent, '6A 82' not '6D 00', which is
        # exactly the status `get_pivman_data`'s own `except ApduError` branch treats as
        # "no data yet, start blank" rather than a failure worth surfacing. Since
        # ADR-0074, an object PUT DATA actually wrote (a certificate, most likely) comes
        # back for real, wrapped the same way `put_object`/`get_object` in `yubikit.piv`
        # expect: `53 <len> <data>`.
        if apdu.p1 != 0x3F or apdu.p2 != 0xFF:
            return response(b"", SW_WRONG_P1P2)
        object_id = _unpack_object_id(apdu.data)
        if object_id is None:
            return response(b"", SW_INCORRECT_PARAMETERS)
        stored = self.objects.get(object_id)
        if stored is None:
            return response(b"", SW_FILE_NOT_FOUND)
        return response(tlv(0x53, stored), SW_OK)

    def _put_data(self, apdu: CommandAPDU) -> bytes:
        # PUT DATA (INS 'DB'), P1/P2 '3F FF': `5C <len> <object id> 53 <len> <data>`,
        # confirmed against `yubikit.piv.PivSession.put_object`'s own request shape.
        # Requires management-key authentication, like GENERATE -- writing an object is
        # no less a card-administration action than minting a key.
        if apdu.p1 != 0x3F or apdu.p2 != 0xFF:
            return response(b"", SW_WRONG_P1P2)
        if not self.management_key_authenticated:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        object_id, rest = _unpack_object_id(apdu.data, return_rest=True)
        if object_id is None or len(rest) < 1 or rest[0] != 0x53:
            return response(b"", SW_INCORRECT_PARAMETERS)
        # The '53' tag's own length is BER, not necessarily short-form -- a certificate
        # object is routinely well over 128 bytes (ADR-0074's real keys make real,
        # full-size certificates possible for the first time; short-form-only was fine
        # while every stored object was a placeholder).
        parsed = decode_ber_length(rest[1:])
        if parsed is None:
            return response(b"", SW_INCORRECT_PARAMETERS)
        length, data = parsed
        data = data[:length]
        if len(data) != length:
            return response(b"", SW_INCORRECT_PARAMETERS)
        self.objects[object_id] = data
        return response(b"", SW_OK)

    def _set_management_key(self, apdu: CommandAPDU) -> bytes:
        # SET MANAGEMENT KEY (INS 'FF'): `<key type> 9B <len> <key>`, P1 always 'FF', P2
        # 'FF'/'FE' (touch policy, not modelled -- see this module's own constant
        # docstring). Requires management-key authentication first, like PUT DATA/
        # GENERATE -- writing a new management key is exactly the kind of card-
        # administration action those already gate on it.
        if apdu.p1 != 0xFF or apdu.p2 not in (0xFF, 0xFE):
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
        key = apdu.data[3 : 3 + length]
        if length != expected_length or len(key) != expected_length:
            return response(b"", SW_INCORRECT_PARAMETERS)
        self.management_key = key
        return response(b"", SW_OK)

    def _generate_asymmetric_key_pair(self, apdu: CommandAPDU) -> bytes:
        # GENERATE ASYMMETRIC KEY PAIR (INS '47'): `AC <len> 80 01 <algorithm>` (plus,
        # optionally, pin/touch-policy tags this responder does not need to read since it
        # enforces neither) -- confirmed against `yubikit.piv.PivSession.generate_key`'s
        # own request shape, which carries no outer '7C' wrapper unlike GENERAL
        # AUTHENTICATE. Only `_ALGORITHM_ECCP256` is ever implemented, per ADR-0072.
        if apdu.p1 != 0x00 or apdu.p2 not in _KEY_REFERENCES:
            return response(b"", SW_INCORRECT_PARAMETERS)
        if not self.management_key_authenticated:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        algorithm = _unpack_generate_algorithm(apdu.data)
        if algorithm != _ALGORITHM_ECCP256:
            return response(b"", SW_INCORRECT_PARAMETERS)

        private_key = ec.generate_private_key(ec.SECP256R1())
        self.keys[apdu.p2] = private_key
        self.pin_policies[apdu.p2] = _unpack_generate_pin_policy(apdu.data)
        point = private_key.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )
        return response(tlv(0x7F49, tlv(0x86, point)), SW_OK)
