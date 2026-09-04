"""An OpenPGP card 3.4 applet double: the subset `oct pin set-user`/`set-admin`,
`oct system factory-reset`, and key generation actually drive, and nothing else.

Since [ADR-0074](../../docs/adr/0074-the-double-may-depend-on-a-real-crypto-library.md),
GENERATE ASYMMETRIC KEY PAIR mints a real curve25519 keypair via `cryptography`
(`ed25519.Ed25519PrivateKey`/`x25519.X25519PrivateKey`, matching `oct`'s own
`--algo curve25519`, the only algorithm this responder implements -- `rsa4096` is not
modelled) -- under
[ADR-0072](../../docs/adr/0072-the-double-implements-p-256-and-never-handles-real-material.md)'s
still-standing guardrails: the private key never leaves `OpenPGPApplet.private_keys`, this
module is never importable from `src/cryptid/`, and every key it produces belongs to a
simulated card that exists for the length of one test -- never real material, and never
asked to be.

> [!CAUTION]
> The keys this module generates are for a simulated card that exists for the length of
> one test. This code lives only under `hardware-double/`, never `src/cryptid/`, and must
> never be given real key material.

APDU shapes verified against the OpenPGP Smart Card Application V3.4.1 specification
(gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.1.pdf), section 7.2, not against
`oct`'s source:

- VERIFY (INS '20'), section 7.2.2 -- P2 '81'/'82' select PW1, '83' selects PW3; P1 '00'
  with data checks the password, P1 'FF' resets its verified status.
- CHANGE REFERENCE DATA (INS '24'), section 7.2.3 -- P2 '81' (PW1) or '83' (PW3); data is
  the current password immediately followed by the new one, undelimited, with the current
  password's length known to the card (here, tracked per-PIN) rather than sent explicitly.
- TERMINATE DF (INS 'E6') then ACTIVATE FILE (INS '44'), section 7.2.16-7.2.17 -- the
  reset sequence. TERMINATE DF requires PW3 verified (or PW3 already blocked, since a
  blocked admin PIN must not be able to brick the card); ACTIVATE FILE is a dummy command
  unless the applet is in the terminated state TERMINATE DF put it in.
- GENERATE ASYMMETRIC KEY PAIR (INS '47'), P1 '80', CRT tags 'B6'/'B8'/'A4' for the
  signature/decryption/authentication slots -- section 7.2.10 (verified against the spec's
  worked example, not `oct`'s invocation of it). Returns a real DO '7F49'/'86' public key:
  Ed25519 for 'sig'/'aut', X25519 for 'dec' -- `oct admin generate --algo curve25519`'s own
  key-per-slot split, not one keypair reused across slots.
- PUT DATA (INS 'DA'), section 7.2.7 -- tags 'C1'/'C2'/'C3' (Algorithm Attributes
  Signature/Decryption/Authentication, section 7.2.11/4.4.3.7) only: a 1-byte algorithm ID
  followed by a raw (untagged) curve OID. `oct admin generate --algo <a>` PUT DATAs these
  before GENERATE to select the algorithm; this responder accepts exactly the two
  curve25519 shapes GENERATE can act on (EdDSA '16' + OID '2B 06 01 04 01 DA 47 0F 01' for
  'sig'/'aut', ECDH '12' + OID '2B 06 01 04 01 97 55 01 05 01' for 'dec') and refuses
  anything else. Tags 'C7'-'C9'/'CE'-'D0' (per-slot fingerprint/generation-time, section
  4.4.3.10/4.4.3.11) are accepted without validation and stored per slot -- `generate_key`'s
  own doc comment in the `openpgp-card` crate says it "implicitly sets ... fingerprint and
  timestamp" right after GENERATE, unconditionally. GET DATA answers them back composed
  into 'C5'/'CD' (all three fingerprints/generation-times concatenated), nested under
  Application Related Data the same way Algorithm Attributes already is -- see that DO's
  own bullet below and task 10's own `[!NOTE]` for why this needed its own task.
- PUT DATA key import (INS 'DB', P1 '3F' P2 'FF'), section 7.2.11/4.4.3.12 -- an Extended
  Header List DO ('4D', constructed): one Control Reference Template (`B6`/`B8`/`A4`,
  selecting the sig/dec/aut slot the same way GENERATE's own CRT tag does) followed by the
  Cardholder Private Key Template ('7F48', a sequence of tag+length headers with no value
  bytes of their own, declaring how the private-key components are split) and then '5F48'
  (those components' raw bytes, concatenated in the order '7F48' declared). Only the
  private scalar (component tag '92') is read; a '99' (public key) component, had one
  arrived, would be ignored rather than required -- `import_format` stays `None` here since
  this responder models no `algorithm_information_cached()` (tag 'FA', task 09's own
  scope), so real `oct` never sends one on this path. Requires PW3 verified, the same guard
  `_put_data`'s algorithm-attribute branch already uses. Stores into `private_keys[slot]`
  and sets `subkeys[slot] = True`, matching GENERATE's own bookkeeping -- `oct status`/GET
  DATA cannot tell an imported key from a minted one, which is correct: neither can a real
  card.
- PSO: COMPUTE DIGITAL SIGNATURE (INS '2A', P1 '9E' P2 '9A'), section 7.2.10 -- signs
  `apdu.data` directly with the 'sig' slot's Ed25519 key (EdDSA hashes internally; there
  is no separate digest-in step the way RSA/ECDSA needs). Requires PW1 verified. This is
  `oct admin generate --output`'s self-certification signature, the last APDU in the
  sequence a certificate actually comes out of -- confirmed end to end against real `gpg
  --check-sigs` (3 good signatures: primary self-sig, both subkey binding sigs), not
  merely that the responder returns '90 00'.
- GET DATA (INS 'CA'), section 7.2.6 -- tag '00 6E' (Application Related Data), a
  constructed DO whose only child modelled is '4F' (Application Identifier, section
  4.2.1): a full 16-byte AID, 'D2 76 00 01 24' (the registered OpenPGP RID) + application
  '01' + a 2-byte version + 2-byte manufacturer + 4-byte serial + 2 RFU bytes -- every
  real client that identifies a card at all (`oct list`'s own ident, in particular) reads
  this DO before it will act on anything else. 'C1'/'C2'/'C3' (Algorithm Attributes) are
  also directly readable, defaulting to the curve25519 shapes above until PUT DATA
  overrides them -- `oct admin generate` with no `--algo` reads these back to learn
  "the algorithm currently set on card" (its own `--help` wording) before GENERATE. 'C5'
  (all three fingerprints) and 'CD' (all three generation times) are also nested here, one
  composite DO each, all-zero for a slot with no key on it -- `openpgp-card`'s
  `ApplicationRelatedData::fingerprints` parses them out of this same tree, never issuing a
  standalone GET DATA of its own; `oct status`/`oct sign` both read this DO before doing
  anything else, and fail outright ("Failed to get fingerprints") without it, found while
  driving them against this responder for real (not merely unit-tested against mocked
  `oct`) for the first time. Tag '00 65' (Cardholder Related Data, section 4.4.2) is also
  read unconditionally by the same `oct` commands, ahead of Application Related Data --
  modelled here as a permanently-empty constructed DO, since nothing in this double's
  scope ever sets a cardholder name. '00 5E' (Login Data) and '5F 50' (URL) are read the
  same way and stay permanently empty for the same reason.
- PUT DATA (INS 'DA') tags 'D6'/'D7'/'D8' (User Interaction Flag, section 4.4.3.6) --
  `oct admin touch --key SLOT --policy POLICY` PUT DATAs a 2-byte value (policy byte,
  feature-support byte) to the sig/dec/aut slot's own UIF tag after a PW3 VERIFY, the
  same gating `_put_data`'s algorithm-attribute/metadata branches already use. This
  responder never reads the feature-support byte for anything -- it is round-tripped,
  never inspected. Modelled as inert state only, per task 15's own scope: nothing here
  or in `plugin_pgp`/the conformance harness ever makes a `PSO`/`GENERATE ASYMMETRIC KEY
  PAIR` actually gate on it, matching `01-grilling-hardware-test-doubles.md`'s standing
  verdict that touch *enforcement* cannot be simulated by the applet route. Confirmed
  empirically, not from the spec's tag numbers alone: `openpgp-card-0.7.0`'s
  `Card::set_touch_policy` (`src/lib.rs`) reads the *current* UIF back first
  (`ApplicationRelatedData::uif_pso_cds`/`uif_pso_dec`/`uif_pso_aut`, `src/ocard/
  data.rs`, tags `Tags::UifSig`/`UifDec`/`UifAuth` = `'D6'`/`'D7'`/`'D8'`,
  `src/ocard/tags.rs`) and raises `UnsupportedFeature("User Interaction Flag not
  available")` -- the exact error this task closes -- whenever that read comes back
  `None`, i.e. whenever the tag is simply absent from Application Related Data's own
  tree. There is no Extended Capabilities gating bit for this at all (the task's own
  "likely shape" notes guessed one; tracing `oct admin touch` against an unpatched build
  of this responder found a standalone `GET DATA '00 F9'` -- `Tags::KdfDo`, unrelated to
  touch -- immediately before the PW3 VERIFY, then nothing else reads Extended
  Capabilities on this path at all). So the fix is presence, not a flag: 'D6'/'D7'/'D8'
  are now always in the tree (like Algorithm Attributes' own defaults), never withheld.
  `TouchPolicy`'s own wire encoding (`data.rs`'s `From<u8>`) is the crate's own
  `0`/`1`/`2`/`3`/`4` for Off/On/Fixed/Cached/CachedFixed -- not the vendor
  `0x20`-family byte values the task's own "likely shape" notes guessed from the spec
  alone.
- GET DATA answers 'D6'/'D7'/'D8' back the same way Algorithm Attributes/metadata are --
  nested under Application Related Data's Discretionary Data Objects ('73'), never as a
  standalone GET DATA of their own, matching `find()`'s own recursive-search shape
  (`ocard/tlv.rs`) rather than a flat lookup: `set_touch_policy` only ever calls
  `self.state.tx.state.ard().uif_pso_cds()`, which walks the cached '00 6E' tree, so
  nesting is enough regardless of which composite DO it lands under.
- Status words: '90 00' success, '63 CX' wrong password with X retries left, '69 83'
  password blocked, '69 82' security status not satisfied, '6A 82' data object not found,
  all from section 7.3.

Retry counters default to 3 per section on PW error-counter handling, and reach 0 (blocked)
rather than going negative, matching "After correctly verifying the PW... error counter
with an initial value of 3."
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Union

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .apdu import (
    SW_AUTH_METHOD_BLOCKED,
    SW_CONDITIONS_NOT_SATISFIED,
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

_DEFAULT_PW1 = "123456"
_DEFAULT_PW3 = "12345678"
_DEFAULT_RETRIES = 3

_P2_TO_PW = {0x81: "PW1", 0x82: "PW1", 0x83: "PW3"}
_CRT_TO_SLOT = {0xB6: "sig", 0xB8: "dec", 0xA4: "aut"}

_TAG_APPLICATION_IDENTIFIER = 0x4F
_TAG_APPLICATION_RELATED_DATA = 0x6E
_TAG_CARDHOLDER_RELATED_DATA = 0x0065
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
# DATAs both, unconditionally, right after GENERATE succeeds (`generate_key`'s own
# doc-comment: "This implicitly sets the algorithm attributes, fingerprint and
# timestamp") -- confirmed against `openpgp-card-0.7.0/src/ocard/keys.rs`, found only by
# running `oct admin generate` for real and reading the APDU trace it left, not from the
# spec section numbers alone. Stored per slot (not merely discarded, unlike this
# responder's earlier revision) so the composite 'C5'/'CD' DOs below can answer GET DATA
# back out of the parsed Application Related Data tree, the same nesting pattern
# Algorithm Attributes already uses -- see `_get_data`'s own comment on that, and this
# task's own note: `openpgp-card`'s `ApplicationRelatedData::fingerprints`/
# `cardholder_certificates` parse 'C5' (all three fingerprints concatenated, 20 bytes
# each) and 'CD' (all three generation times, 4 bytes each) as `006E`'s own children,
# never issuing a standalone GET DATA 'C7'-'C9'/'CE'-'D0' of their own -- confirmed
# empirically (`oct status` against an unpatched build of this responder failed with
# "Failed to get fingerprints" despite GET DATA never being asked for those tags
# directly).
_TAG_FINGERPRINT = {0xC7: "sig", 0xC8: "dec", 0xC9: "aut"}
_TAG_GENERATION_TIME = {0xCE: "sig", 0xCF: "dec", 0xD0: "aut"}
_TAG_METADATA = set(_TAG_FINGERPRINT) | set(_TAG_GENERATION_TIME)
_TAG_ALL_FINGERPRINTS = 0xC5
_TAG_ALL_GENERATION_TIMES = 0xCD
_FINGERPRINT_LENGTH = 20
_GENERATION_TIME_LENGTH = 4
_SLOTS = ("sig", "dec", "aut")

# Section 4.4.3.6: User Interaction Flag -- 'D6'/'D7'/'D8', one per sig/dec/aut slot
# (`plugin_pgp`'s own `PURPOSE_TOUCH_SLOT` never targets the OpenPGP card application's
# separate Attestation slot 'D9', so this responder does not model it either). A 2-byte
# value: a policy byte (`openpgp-card-0.7.0`'s own `TouchPolicy` wire encoding --
# `0`/`1`/`2`/`3`/`4` for Off/On/Fixed/Cached/CachedFixed, confirmed against
# `ocard/data.rs`'s `From<u8>`, not the vendor `0x20`-family byte values guessed before
# tracing) plus a feature-support byte this responder only ever round-trips, never reads.
# See the module docstring's own PUT DATA/GET DATA bullets for why *presence* of the tag
# in Application Related Data, not any Extended Capabilities bit, is what
# `Card::set_touch_policy` actually gates on -- so every slot defaults to present
# (`_DEFAULT_TOUCH_POLICY`, Off/no features) rather than absent.
_TAG_UIF = {0xD6: "sig", 0xD7: "dec", 0xD8: "aut"}
_TOUCH_POLICY_LENGTH = 2
_DEFAULT_TOUCH_POLICY = bytes([0x00, 0x00])

# Section 4.4.3.12: the PUT DATA key-import shape, keyed by ('P1', 'P2') the same way
# every other DO tag in this module is -- 'oct admin import' targets '3F FF' unconditionally
# (`openpgp-card`'s own `import_key`, confirmed against `commands/admin.rs`'s
# `ImportCommand`), the Extended Header List DO ('4D') carrying everything else this
# responder needs: which slot (CRT tag), and the private scalar (component '92') inside
# the Cardholder Private Key Template ('7F48') / concatenated key data ('5F48') pair.
_TAG_PUT_DATA_KEY_IMPORT = 0x3FFF
_TAG_EXTENDED_HEADER_LIST = 0x4D
_TAG_CARDHOLDER_PRIVATE_KEY_TEMPLATE = 0x7F48
_TAG_CONCATENATED_KEY_DATA = 0x5F48
_TAG_PRIVATE_SCALAR = 0x92

# Section 7.2.11 PSO: DECIPHER's own ECDH shape -- "the card supports a partial decrypt
# only": the host sends a Cipher DO ('A6') nesting a Public Key DO ('7F49') nesting the
# External Public Key ('86', the ephemeral key `sq`/`oct` generated for this one
# message), and the card answers with the raw X25519 shared secret -- never the message
# itself, which stays the host's own AESKeyWrap/HKDF job (RFC 6637). Confirmed against
# `openpgp-card-0.7.0`'s `ocard::mod::decipher`/`Cryptogram::ECDH`, not guessed from the
# spec's prose alone.
_TAG_CIPHER = 0xA6
_TAG_PUBLIC_KEY_DO = 0x7F49
_TAG_EXTERNAL_PUBLIC_KEY = 0x86

# Section 4.4.3.7: Algorithm Attributes -- a 1-byte algorithm ID followed by a raw
# (untagged) curve OID for ECC algorithms. `oct admin generate --algo curve25519` splits
# by slot: EdDSA (id '16') for 'sig'/'aut', ECDH (id '12') for 'dec' -- confirmed against
# `admin.rs`'s `AlgoSimple::Curve25519` mapping, not guessed from the OID names alone.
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

_PrivateKey = Union[ed25519.Ed25519PrivateKey, x25519.X25519PrivateKey]

# The `openpgp-card` crate reads Historical Bytes back out of Application Related Data
# itself (DO '5F52', a direct child of '6E'), not out of the ATR -- see
# `ocard/data.rs::ApplicationRelatedData::historical_bytes` in the crate's own source.
# The value is the same YubiKey-4 compact-TLV vector the ATR below also carries (the two
# are meant to describe the same card and real cards keep them in sync, but nothing here
# reads the ATR's historical bytes back out through GET DATA, so the value is duplicated
# rather than shared).
_HISTORICAL_BYTES = bytes.fromhex("0073000080059000")

# Section 4.4.3.5-ish: a 10-byte flags/limits block every real client (including the
# `openpgp-card` crate `oct` is built on) parses out of Application Related Data's
# Discretionary Data Objects ('73') before it will act on anything else -- all-zero here
# (no extended feature this double doesn't implement is ever claimed as present), except
# byte 1's key-import bit stays unset too since GENERATE ASYMMETRIC KEY PAIR is the only
# key-provisioning path 05 models, and byte 0's bit '04' (algorithm attributes changeable,
# `ExtendedCapabilities::algo_attrs_changeable` in the `openpgp-card` crate) is set -- read
# straight from crates.io's `openpgp-card-0.7.0/src/ocard/data/extended_cap.rs`, since
# `admin.set_algorithm_attributes` silently no-ops PUT DATA (sends nothing at all) rather
# than erroring when this bit is unset, which is what made task 09's original repro of
# `oct admin generate`'s "Data not found" error trace back here rather than to PUT DATA.
_EXTENDED_CAPABILITIES = bytes([0x04]) + bytes(9)

# Section 4.4.3.6: PW Status Bytes ('C4'), a live 7-byte block -- unlike Extended
# Capabilities this is not a constant, since bytes 5-7 are each PIN's current retry
# counter, read straight off `self.pw1`/`self.pw3`/`_DEFAULT_RETRIES` (no reset code is
# modelled, so its slot stays zero throughout). Byte 1 '01' claims PW1 stays valid for
# multiple PSO:CDS operations (this double has no PSO:CDS to enforce otherwise); bytes
# 2-4 are the max password lengths this double accepts, chosen well above
# `_DEFAULT_PW1`/`_DEFAULT_PW3`'s own lengths.
_PW_STATUS_VALIDITY = bytes([0x01])
_PW_MAX_LENGTHS = bytes([0x7F, 0x00, 0x7F])

# Section 4.2.1: RID 'D2 76 00 01 24' + application '01', a version, a manufacturer, a
# serial, and 2 RFU bytes -- 16 bytes total. The version/manufacturer values are this
# double's own, not a real card's, and nothing depends on their meaning. The serial is
# not free, though: `plugin_yubikey.provision.resolve_identifier`/
# `plugin_pgp.landing.resolve_identifier` both read it back out of this AID to pick this
# card by the schema's declared `serial`, so it has to agree with `otp.py`'s own
# `_SERIAL` -- this double presenting two different serials off two different applets
# would be a bug in the double, not a fact worth modelling.
_AID = (
    bytes.fromhex("D276000124") + bytes([0x01]) + bytes.fromhex("0304F5F500BC614E0000")
)


@dataclass
class _Password:
    value: str
    retries_left: int = _DEFAULT_RETRIES
    verified: bool = False

    def blocked(self) -> bool:
        return self.retries_left == 0

    def check(self, candidate: str) -> bool:
        if self.blocked():
            return False
        if candidate == self.value:
            self.retries_left = _DEFAULT_RETRIES
            self.verified = True
            return True
        self.retries_left -= 1
        self.verified = False
        return False


@dataclass
class OpenPGPApplet:
    """One card's OpenPGP applet state. Reset to factory values by `reset()`, which is
    what `factory-reset` and TERMINATE DF/ACTIVATE FILE both ultimately call -- not a
    power cycle (see `deselect()`, which is what that means for this applet)."""

    pw1: _Password = field(default_factory=lambda: _Password(_DEFAULT_PW1))
    pw3: _Password = field(default_factory=lambda: _Password(_DEFAULT_PW3))
    subkeys: dict[str, bool] = field(default_factory=dict)
    # The private keys GENERATE actually minted, keyed the same as `subkeys` -- kept
    # separate from `subkeys` (which stays a bool presence flag) because pre-existing
    # tests assert `subkeys == {"sig": True}` and this responder doesn't own the right to
    # widen that shape unasked. Never read from outside this module: it is what the
    # docstring's guardrail means by "never leaves `OpenPGPApplet.private_keys`."
    private_keys: dict[str, _PrivateKey] = field(default_factory=dict)
    algorithm_attributes: dict[str, bytes] = field(
        default_factory=lambda: dict(_DEFAULT_ALGORITHM_ATTRIBUTES)
    )
    # Per-slot fingerprint ('C7'-'C9') and generation-time ('CE'-'D0') DOs, as PUT DATA
    # last set them -- composed back into 'C5'/'CD' on GET DATA. See `_TAG_METADATA`'s
    # own comment for why the readback goes through those composite tags rather than the
    # per-slot ones PUT DATA writes.
    fingerprints: dict[str, bytes] = field(default_factory=dict)
    generation_times: dict[str, bytes] = field(default_factory=dict)
    # Per-slot User Interaction Flag ('D6'/'D7'/'D8'), as PUT DATA last set them --
    # defaults to `_DEFAULT_TOUCH_POLICY` (Off) for every slot, never absent. See
    # `_TAG_UIF`'s own comment for why presence, not a default value, is the part that
    # matters.
    touch_policies: dict[str, bytes] = field(
        default_factory=lambda: {slot: _DEFAULT_TOUCH_POLICY for slot in _SLOTS}
    )
    _terminated: bool = False

    def reset(self) -> None:
        self.pw1 = _Password(_DEFAULT_PW1)
        self.pw3 = _Password(_DEFAULT_PW3)
        self.subkeys = {}
        self.private_keys = {}
        self.algorithm_attributes = dict(_DEFAULT_ALGORITHM_ATTRIBUTES)
        self.fingerprints = {}
        self.generation_times = {}
        self.touch_policies = {slot: _DEFAULT_TOUCH_POLICY for slot in _SLOTS}
        self._terminated = False

    def deselect(self) -> None:
        """What a real card actually does across a power cycle (ATR reset): PIN/PUK
        values, retry counters, and subkeys are non-volatile and survive; only which
        password is currently verified is session state, and that is what a reset
        clears. Confused with `reset()` (which wipes everything back to factory
        defaults) until an empirical run of two real `oct pin set-admin` invocations in
        one session -- across which `pcscd` resets the card between disconnects -- found
        the second invocation's own just-changed PIN already gone; see 06's session
        notes on the virtual reader."""
        self.pw1.verified = False
        self.pw3.verified = False

    def handle(self, apdu: CommandAPDU) -> bytes:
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
            return self._put_data(apdu)
        if apdu.ins == 0xDB:
            # PUT DATA (Odd Instruction), section 7.2.8 -- a separate INS byte from
            # ordinary PUT DATA above, used for constructed/complex DOs including key
            # import; the tag-dispatch inside `_put_data` already tells them apart, so
            # this responder shares the one method rather than duplicating it.
            return self._put_data(apdu)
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
            # Algorithm Attributes ('C1'/'C2'/'C3') must be nested here, not only
            # directly readable -- the `openpgp-card` crate's `generate_key` (what
            # `oct admin generate` calls) reads them out of Application Related Data's
            # own parsed tree (`ApplicationRelatedData::algorithm_attributes`,
            # `self.0.find(key_type.algorithm_tag())`), never issuing a standalone GET
            # DATA 'C1'/'C2'/'C3' of its own -- confirmed against
            # crates.io's `openpgp-card-0.7.0/src/ocard/data.rs`, not guessed from the
            # spec's own "also directly readable" wording alone.
            algorithm_attribute_dos = b"".join(
                tlv(tag, self.algorithm_attributes[slot])
                for tag, slot in _TAG_ALGORITHM_ATTRIBUTES.items()
            )
            # 'C5'/'CD' -- all three fingerprints/generation-times concatenated in
            # sig/dec/aut order, one composite DO each, the same nesting Algorithm
            # Attributes already gets (see `_TAG_METADATA`'s own comment for why). A
            # slot that has never had a key land on it reads back as all-zero, the
            # same "absent key" answer a real card gives (section 4.4.3.10/4.4.3.11).
            all_fingerprints = b"".join(
                self.fingerprints.get(slot, bytes(_FINGERPRINT_LENGTH))
                for slot in _SLOTS
            )
            all_generation_times = b"".join(
                self.generation_times.get(slot, bytes(_GENERATION_TIME_LENGTH))
                for slot in _SLOTS
            )
            # 'D6'/'D7'/'D8' -- User Interaction Flag, one per slot, always present (see
            # `_TAG_UIF`'s own comment for why absence, not any Extended Capabilities
            # bit, is what `oct admin touch` actually refuses on).
            touch_policy_dos = b"".join(
                tlv(tag, self.touch_policies[slot]) for tag, slot in _TAG_UIF.items()
            )
            discretionary_data_objects = (
                tlv(_TAG_EXTENDED_CAPABILITIES, _EXTENDED_CAPABILITIES)
                + algorithm_attribute_dos
                + tlv(_TAG_PW_STATUS_BYTES, self._pw_status_bytes())
                + tlv(_TAG_ALL_FINGERPRINTS, all_fingerprints)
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
            # Section 4.4.2 -- `openpgp-card`'s `Card::pubkey_output`/`OpenPgp::status`
            # both read Cardholder Related Data before Application Related Data;
            # confirmed empirically (`oct status` against this responder, unpatched,
            # fails outright on this tag alone before ever reaching fingerprints). No
            # child DO ('5B' Name, '5F2D' Language, '5F35' Sex) is modelled -- nothing
            # in this double's scope sets a cardholder name, so an empty constructed DO
            # (no children set) is the correct "none of this is configured" answer.
            return response(tlv(_TAG_CARDHOLDER_RELATED_DATA, b""), SW_OK)
        if tag == _TAG_URL:
            # Section 4.4.3.4 -- 'oct status' reads this back too (the certificate
            # retrieval URL); no PUT DATA path for it exists in this double's scope, so
            # it stays permanently empty, same "not configured" answer as above.
            return response(b"", SW_OK)
        if tag == _TAG_LOGIN_DATA:
            # Section 4.4.3.3 -- also read unconditionally by 'oct status'; same
            # "never configured" answer.
            return response(b"", SW_OK)
        if tag == _TAG_SECURITY_SUPPORT_TEMPLATE:
            # Section 7.2.18/4.4.3.9 -- Security Support Template, a constructed DO
            # whose only child ('93', Digital Signature Counter) is a 3-byte counter of
            # PSO:CDS operations since the card's last reset. `oct status` reads this
            # unconditionally too; no counter is modelled (no test in this double's
            # scope asserts a value), so it stays permanently zero rather than tracked.
            return response(
                tlv(_TAG_SECURITY_SUPPORT_TEMPLATE, tlv(0x93, bytes(3))), SW_OK
            )
        if tag == _TAG_APPLICATION_IDENTIFIER:
            return response(tlv(_TAG_APPLICATION_IDENTIFIER, _AID), SW_OK)
        if tag == _TAG_PW_STATUS_BYTES:
            # Also directly readable, not only nested under Discretionary Data Objects
            # -- section 7.2.6 lists 'C4' among the DOs GET DATA may fetch on its own,
            # and real clients (`oct`'s PIN-retry reporting) read it this way.
            return response(self._pw_status_bytes(), SW_OK)
        slot = _TAG_ALGORITHM_ATTRIBUTES.get(tag)
        if slot is not None:
            return response(self.algorithm_attributes[slot], SW_OK)
        return response(b"", SW_INS_NOT_SUPPORTED)

    def _put_data(self, apdu: CommandAPDU) -> bytes:
        tag = (apdu.p1 << 8) | apdu.p2
        if tag == _TAG_PUT_DATA_KEY_IMPORT:
            return self._import_key(apdu)
        touch_policy_slot = _TAG_UIF.get(tag)
        if touch_policy_slot is not None:
            if not self.pw3.verified:
                return response(b"", SW_SECURITY_NOT_SATISFIED)
            if len(apdu.data) != _TOUCH_POLICY_LENGTH:
                return response(b"", SW_INCORRECT_PARAMETERS)
            self.touch_policies[touch_policy_slot] = apdu.data
            return response(b"", SW_OK)
        fingerprint_slot = _TAG_FINGERPRINT.get(tag)
        generation_time_slot = _TAG_GENERATION_TIME.get(tag)
        if fingerprint_slot is not None or generation_time_slot is not None:
            if not self.pw3.verified:
                return response(b"", SW_SECURITY_NOT_SATISFIED)
            if fingerprint_slot is not None:
                self.fingerprints[fingerprint_slot] = apdu.data
            else:
                self.generation_times[generation_time_slot] = apdu.data
            return response(b"", SW_OK)
        slot = _TAG_ALGORITHM_ATTRIBUTES.get(tag)
        if slot is None:
            return response(b"", SW_INS_NOT_SUPPORTED)
        if not self.pw3.verified:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        if apdu.data not in (_ALGORITHM_ATTRIBUTES_EDDSA, _ALGORITHM_ATTRIBUTES_ECDH):
            # Only the two curve25519 shapes GENERATE can act on are accepted -- a real
            # card's algorithm list is broader (RSA, other curves); this responder's is
            # not, per the module docstring.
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
            # Anything else (e.g. a '99' public key, had one arrived) is read and
            # ignored -- this responder never asks for one, per the module docstring.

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
                # "The sad reversed x25519 wire format in OpenPGP" -- confirmed against
                # `openpgp-card-rpgp`'s own `private.rs` comment: the scalar `oct admin
                # import` uploads for a Curve25519 ECDH key is `secret.to_bytes_rev()`,
                # byte-reversed from the native little-endian scalar RFC 7748 (and this
                # `cryptography` library's own `X25519PrivateKey`) expects -- reversed
                # back here, or every decrypt against an imported (never generated) `dec`
                # key derives a shared secret from the wrong scalar entirely. EdDSA's
                # signing scalar carries no such reversal (`private.rs`'s own EdDSA arm,
                # `m.as_bytes()` untouched), so only this branch reverses.
                private_key = x25519.X25519PrivateKey.from_private_bytes(scalar[::-1])
            else:
                # Unreachable while `_put_data`'s algorithm-attributes branch only ever
                # accepts the two curve25519 shapes -- guarded anyway, same reasoning as
                # `_generate_asymmetric_key_pair`'s own equivalent branch.
                return response(b"", SW_INCORRECT_PARAMETERS)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)

        self.subkeys[slot] = True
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
            pw.verified = False
            return response(b"", SW_OK)
        if apdu.p1 != 0x00:
            return response(b"", SW_WRONG_P1P2)
        if not apdu.data:
            if pw.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            if pw.verified:
                return response(b"", SW_OK)
            return response(b"", sw_retries_remaining(pw.retries_left))
        if pw.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        candidate = apdu.data.decode("utf-8", errors="replace")
        if pw.check(candidate):
            return response(b"", SW_OK)
        if pw.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        return response(b"", sw_retries_remaining(pw.retries_left))

    def _change_reference_data(self, apdu: CommandAPDU) -> bytes:
        pw = self._pw_for(apdu.p2)
        if pw is None or apdu.p2 == 0x82:
            return response(b"", SW_WRONG_P1P2)
        if pw.blocked():
            return response(b"", SW_AUTH_METHOD_BLOCKED)
        old_len = len(pw.value)
        if len(apdu.data) <= old_len:
            return response(b"", SW_INCORRECT_PARAMETERS)
        old = apdu.data[:old_len].decode("utf-8", errors="replace")
        new = apdu.data[old_len:].decode("utf-8", errors="replace")
        if old != pw.value:
            pw.retries_left -= 1
            pw.verified = False
            if pw.blocked():
                return response(b"", SW_AUTH_METHOD_BLOCKED)
            return response(b"", sw_retries_remaining(pw.retries_left))
        pw.value = new
        pw.retries_left = _DEFAULT_RETRIES
        pw.verified = True
        return response(b"", SW_OK)

    def _terminate_df(self, apdu: CommandAPDU) -> bytes:
        # Section 7.2.16: allowed after PW3 verification, or unconditionally once PW3 is
        # blocked -- "this prevents the card from any status that makes it unusable."
        if not (self.pw3.verified or self.pw3.blocked()):
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        self._terminated = True
        return response(b"", SW_OK)

    def _activate_file(self, apdu: CommandAPDU) -> bytes:
        # Section 7.2.17: a dummy command outside the terminated state, resets everything
        # to factory defaults inside it.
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
            # Section 7.2.10: P1 '81' is "read public key" -- fetch an already-landed
            # slot's public key back out without generating a new one. `oct sign`/`oct
            # decrypt` both call this ahead of PSO (to bind the signature packet to the
            # right public key), unconditionally, before this responder's own P1 '80'
            # path is ever touched by anything other than `oct admin generate` -- found
            # empirically (`oct sign` against this responder, unpatched, failed with
            # `IncorrectParametersCommandDataField` on exactly this APDU shape), not
            # from the spec's P1 '81' text alone. No PW3 requirement -- reading a
            # public key back is not privileged the way minting a new one is.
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
            # Unreachable while `_put_data` only ever accepts the two curve25519
            # shapes -- guarded anyway so a future algorithm addition to
            # `algorithm_attributes` fails loudly here instead of minting nothing.
            return response(b"", SW_INCORRECT_PARAMETERS)
        self.subkeys[slot] = True
        self.private_keys[slot] = private_key
        public_key = private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        return response(tlv(0x7F49, tlv(0x86, public_key)), SW_OK)

    def _perform_security_operation(self, apdu: CommandAPDU) -> bytes:
        if apdu.p1 == 0x80 and apdu.p2 == 0x86:
            return self._decipher(apdu)
        # PSO: COMPUTE DIGITAL SIGNATURE (INS '2A', P1 'B6'... no -- P1 '9E' P2 '9A'),
        # section 7.2.10 -- the last leg of `oct admin generate --output`'s self-
        # certification: `openpgp-card-rpgp` signs the certificate's to-be-signed data
        # with the card's own 'sig' key, over the real PSO:CDS APDU shape, not a stub.
        # For EdDSA (the only algorithm this responder mints), `apdu.data` is the message
        # itself -- Ed25519 is "PureEdDSA", hashing internally, unlike RSA/ECDSA's
        # pre-hashed digest-in -- confirmed against `openpgp-card-rpgp`'s own EdDSA
        # signing path, not assumed from the RSA/ECDSA-shaped spec text alone.
        if apdu.p1 != 0x9E or apdu.p2 != 0x9A:
            return response(b"", SW_INS_NOT_SUPPORTED)
        if not self.pw1.verified:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        private_key = self.private_keys.get("sig")
        if not isinstance(private_key, ed25519.Ed25519PrivateKey):
            return response(b"", SW_CONDITIONS_NOT_SATISFIED)
        # Section 7.2.2's PW1 mode 81 (single-use unless PW Status Byte 1 claims
        # multi-CDS validity, which `_PW_STATUS_VALIDITY` above does) -- this
        # responder's default claims multi-use, so verification does not drop here.
        return response(private_key.sign(apdu.data), SW_OK)

    def _decipher(self, apdu: CommandAPDU) -> bytes:
        # PSO: DECIPHER (P1 '80' P2 '86'), section 7.2.11 -- PW1 mode 82, a separate
        # verified-ness from PSO:CDS's mode 81, but this responder's `_Password` model
        # (like a real card's, `_P2_TO_PW`'s own comment) does not distinguish the two
        # once-verified, so the same `self.pw1` this class already tracks answers both.
        if not self.pw1.verified:
            return response(b"", SW_SECURITY_NOT_SATISFIED)
        try:
            outer = decode_tlv(apdu.data)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)
        cipher = next((value for tag, value in outer if tag == _TAG_CIPHER), None)
        if cipher is None:
            return response(b"", SW_INCORRECT_PARAMETERS)
        try:
            nested = decode_tlv(cipher)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)
        public_key_do = next(
            (value for tag, value in nested if tag == _TAG_PUBLIC_KEY_DO), None
        )
        if public_key_do is None:
            return response(b"", SW_INCORRECT_PARAMETERS)
        try:
            innermost = decode_tlv(public_key_do)
        except ValueError:
            return response(b"", SW_INCORRECT_PARAMETERS)
        external_public_key = next(
            (value for tag, value in innermost if tag == _TAG_EXTERNAL_PUBLIC_KEY), None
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
        # The raw shared secret, and nothing more -- "the card supports a partial
        # decrypt only" (`ocard::mod::decipher`'s own comment): the RFC 6637 KDF and
        # AESKeyWrap unwrap that turn this into the message key are the host's job, not
        # this responder's.
        shared_secret = private_key.exchange(peer_public_key)
        return response(shared_secret, SW_OK)
