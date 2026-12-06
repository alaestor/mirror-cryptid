"""Bounded CTAP2 double: Ed25519 credentials, PIN protocol 1, reset, and retries.

Presence outcomes are injected by tests, not a model of physical touch or firmware.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest, digest as hmac_digest
from secrets import token_bytes
from collections.abc import Callable
from time import monotonic

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDH,
    SECP256R1,
    EllipticCurvePublicKey,
    generate_private_key,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms as ciphers, modes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .apdu import (
    SW_INS_NOT_SUPPORTED,
    SW_OK,
    SW_WRONG_P1P2,
    CommandAPDU,
    response,
)


_NFCCTAP_MSG = 0x10
_CTAP_GET_INFO = 0x04
_CTAP_CLIENT_PIN = 0x06
_CTAP_RESET = 0x07
_CTAP_CREDENTIAL_MANAGEMENT = 0x0A
_CTAP_MAKE_CREDENTIAL = 0x01
_CTAP_GET_ASSERTION = 0x02
_CTAP_OK = b"\x00"
_CTAP_ERR_INVALID_COMMAND = b"\x01"
_CTAP_ERR_INVALID_PARAMETER = b"\x02"
_CTAP_ERR_INVALID_CBOR = b"\x12"
_CTAP_ERR_NO_CREDENTIALS = b"\x2e"
_CTAP_ERR_INVALID_OPTION = b"\x2c"
_CTAP_ERR_NOT_ALLOWED = b"\x30"
_CTAP_ERR_PIN_INVALID = b"\x31"
_CTAP_ERR_PIN_BLOCKED = b"\x32"
_CTAP_ERR_PIN_AUTH_BLOCKED = b"\x34"
_CTAP_ERR_PIN_NOT_SET = b"\x35"
_CTAP_ERR_PIN_POLICY = b"\x37"
_CTAP_ERR_PIN_AUTH_INVALID = b"\x33"
_CTAP_ERR_PIN_REQUIRED = b"\x36"
_AAGUID = b"\x00" * 16
_SIMULATED_PIN = b"123456"
# YubiKey 5.3 accepts a reset request for five seconds after physical power-up.
_RESET_WINDOW = 5


@dataclass(frozen=True)
class Credential:
    """One discoverable Ed25519 credential held by the simulated applet."""

    credential_id: bytes
    rp_id: str
    user_id: bytes
    private_key: Ed25519PrivateKey
    public_key: bytes
    discoverable: bool
    protection: int | None


class CTAPApplet:
    """Simulated CTAP2 applet supporting GetInfo, MakeCredential, GetAssertion,
    ClientPIN, CredentialManagement, and Reset."""

    def __init__(
        self,
        *,
        pin: bytes | None = _SIMULATED_PIN,
        presence: Callable[[], bytes | None] = lambda: None,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        self.credentials: dict[bytes, Credential] = {}
        self.sign_count = 0
        self._key_agreement = generate_private_key(SECP256R1())
        self._pin_token = token_bytes(32)
        self._rp_enumeration: list[str] = []
        self._cred_enumeration: list[Credential] = []
        self.pin = pin
        self.retries = 8
        self._consecutive_failures = 0
        self._authorized = False
        self.presence = presence
        self._clock = clock
        self._powered_at = clock()

    def deselect(self) -> None:
        """Applet switching is not a power cycle and does not restore PIN retries."""

    def disconnect(self) -> None:
        """Stop using the session token, without restoring physical retry state."""
        self._authorized = False
        self._pin_token = token_bytes(32)
        self._rp_enumeration = []
        self._cred_enumeration = []

    def power_cycle(self) -> None:
        self.disconnect()
        self._key_agreement = generate_private_key(SECP256R1())
        self._consecutive_failures = 0
        self._powered_at = self._clock()

    def select_response(self) -> bytes:
        """Return the CTAP2 version string advertised by the applet."""

        return b"FIDO_2_0"

    def handle(self, apdu: CommandAPDU) -> bytes:
        """Answer the CTAP2 requests this stage models."""

        if apdu.cla != 0x80 or apdu.ins != _NFCCTAP_MSG:
            return response(b"", SW_INS_NOT_SUPPORTED)
        if apdu.p1 or apdu.p2:
            return response(b"", SW_WRONG_P1P2)
        if not apdu.data:
            return self._ctap_error(_CTAP_ERR_INVALID_COMMAND)

        command, payload = apdu.data[0], apdu.data[1:]
        if command == _CTAP_GET_INFO:
            if payload:
                return self._ctap_error(_CTAP_ERR_INVALID_PARAMETER)
            return self._ctap_ok(self._get_info())
        if command == _CTAP_MAKE_CREDENTIAL:
            return self._make_credential(payload)
        if command == _CTAP_GET_ASSERTION:
            return self._get_assertion(payload)
        if command == _CTAP_CLIENT_PIN:
            return self._client_pin(payload)
        if command == _CTAP_CREDENTIAL_MANAGEMENT:
            return self._credential_management(payload)
        if command == _CTAP_RESET:
            if payload:
                return self._ctap_error(_CTAP_ERR_INVALID_PARAMETER)
            if self._clock() - self._powered_at >= _RESET_WINDOW:
                return self._ctap_error(_CTAP_ERR_NOT_ALLOWED)
            if (error := self.presence()) is not None:
                return self._ctap_error(error)
            self.credentials.clear()
            self.pin = None
            self.retries = 8
            self.sign_count = 0
            self.disconnect()
            self._key_agreement = generate_private_key(SECP256R1())
            self._consecutive_failures = 0
            return self._ctap_ok(b"")

        return self._ctap_error(_CTAP_ERR_INVALID_COMMAND)

    def _get_info(self) -> bytes:
        return cbor2.dumps(
            {
                1: ["FIDO_2_0", "FIDO_2_1"],
                2: ["credProtect"],
                3: _AAGUID,
                4: {
                    "rk": True,
                    "up": True,
                    "clientPin": self.pin is not None,
                    "credMgmt": True,
                },
                6: [1],
            },
            canonical=True,
        )

    @staticmethod
    def _decode_cbor_map(payload: bytes) -> dict[object, object] | None:
        try:
            decoded = cbor2.loads(payload)
        except (cbor2.CBORDecodeError, TypeError, ValueError):
            return None
        return decoded if isinstance(decoded, dict) else None

    def _make_credential(self, payload: bytes) -> bytes:
        request = self._decode_cbor_map(payload)
        if request is None:
            return self._ctap_error(_CTAP_ERR_INVALID_CBOR)
        try:
            client_data_hash = request[1]
            rp = request[2]
            user = request[3]
            if not isinstance(rp, dict) or not isinstance(user, dict):
                return self._ctap_error(_CTAP_ERR_INVALID_CBOR)
            rp_id = rp["id"]
            user_id = user["id"]
            algorithms = request[4]
            extensions = request.get(6, {})
            options = request.get(7, {})
        except KeyError:
            return self._ctap_error(_CTAP_ERR_INVALID_CBOR)

        if (
            not isinstance(client_data_hash, bytes)
            or len(client_data_hash) != 32
            or not isinstance(rp_id, str)
            or not isinstance(user_id, bytes)
            or not isinstance(algorithms, list)
            or not isinstance(extensions, dict)
            or not isinstance(options, dict)
            or not any(
                parameter.get("alg") == -8
                for parameter in algorithms
                if isinstance(parameter, dict)
            )
        ):
            return self._ctap_error(_CTAP_ERR_INVALID_PARAMETER)

        protection = extensions.get("credProtect")
        if protection is not None and protection not in (1, 2, 3):
            return self._ctap_error(_CTAP_ERR_INVALID_PARAMETER)
        if options.get("up") is False:
            return self._ctap_error(_CTAP_ERR_INVALID_OPTION)
        pin_auth = request.get(8)
        pin_protocol = request.get(9)
        user_verified = pin_auth is not None or pin_protocol is not None
        if user_verified and not self._valid_pin_auth(
            pin_protocol, pin_auth, client_data_hash
        ):
            return self._ctap_error(_CTAP_ERR_PIN_AUTH_INVALID)
        # This model has PIN-based verification, not a built-in verifier.
        if not user_verified and options.get("uv") is True:
            return self._ctap_error(_CTAP_ERR_INVALID_OPTION)
        if not user_verified and (self.pin is not None or protection == 3):
            return self._ctap_error(_CTAP_ERR_PIN_REQUIRED)
        discoverable = options.get("rk", False) is True

        if (error := self.presence()) is not None:
            return self._ctap_error(error)

        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        credential_id = token_bytes(32)
        credential = Credential(
            credential_id,
            rp_id,
            user_id,
            private_key,
            public_key,
            discoverable,
            protection,
        )
        if discoverable:
            previous = next(
                (
                    item.credential_id
                    for item in self.credentials.values()
                    if item.discoverable
                    and (item.rp_id, item.user_id) == (rp_id, user_id)
                ),
                None,
            )
            if previous is not None:
                del self.credentials[previous]
        self.credentials[credential_id] = credential

        cose_key = {1: 1, 3: -8, -1: 6, -2: public_key}
        auth_data = (
            sha256(rp_id.encode()).digest()
            + bytes(
                [
                    0x41
                    | (0x04 if user_verified else 0)
                    | (0x80 if protection is not None else 0)
                ]
            )
            + b"\x00\x00\x00\x00"
            + _AAGUID
            + len(credential_id).to_bytes(2, "big")
            + credential_id
            + cbor2.dumps(cose_key, canonical=True)
        )
        if protection is not None:
            auth_data += cbor2.dumps({"credProtect": protection}, canonical=True)
        return self._ctap_ok(
            cbor2.dumps({1: "none", 2: auth_data, 3: {}}, canonical=True)
        )

    def _get_assertion(self, payload: bytes) -> bytes:
        request = self._decode_cbor_map(payload)
        if request is None:
            return self._ctap_error(_CTAP_ERR_INVALID_CBOR)
        try:
            rp_id = request[1]
            client_data_hash = request[2]
            allow_list = request.get(3)
            options = request.get(5, {})
        except KeyError:
            return self._ctap_error(_CTAP_ERR_INVALID_CBOR)

        if (
            not isinstance(rp_id, str)
            or not isinstance(client_data_hash, bytes)
            or len(client_data_hash) != 32
            or not isinstance(options, dict)
        ):
            return self._ctap_error(_CTAP_ERR_INVALID_PARAMETER)

        pin_auth = request.get(6)
        pin_protocol = request.get(7)
        user_verified = pin_auth is not None or pin_protocol is not None
        if user_verified and not self._valid_pin_auth(
            pin_protocol, pin_auth, client_data_hash
        ):
            return self._ctap_error(_CTAP_ERR_PIN_AUTH_INVALID)
        if not user_verified and options.get("uv") is True:
            return self._ctap_error(_CTAP_ERR_INVALID_OPTION)
        credential = self._find_credential(rp_id, allow_list, user_verified)
        if credential is None:
            return self._ctap_error(_CTAP_ERR_NO_CREDENTIALS)

        up_required = options.get("up", True) is not False
        if up_required and (error := self.presence()) is not None:
            return self._ctap_error(error)
        if up_required:
            self.sign_count += 1
        flags = (0x01 if up_required else 0x00) | (0x04 if user_verified else 0x00)
        auth_data = (
            sha256(rp_id.encode()).digest()
            + bytes([flags])
            + self.sign_count.to_bytes(4, "big")
        )
        signature = credential.private_key.sign(auth_data + client_data_hash)
        result: dict[int, object] = {
            1: {"id": credential.credential_id, "type": "public-key"},
            2: auth_data,
            3: signature,
        }
        if allow_list is None:
            result[4] = {"id": credential.user_id}
        return self._ctap_ok(cbor2.dumps(result, canonical=True))

    def _client_pin(self, payload: bytes) -> bytes:
        request = self._decode_cbor_map(payload)
        if request is None:
            return self._ctap_error(_CTAP_ERR_INVALID_CBOR)
        try:
            protocol = request[1]
            subcommand = request[2]
        except KeyError:
            return self._ctap_error(_CTAP_ERR_INVALID_CBOR)
        if protocol != 1:
            return self._ctap_error(_CTAP_ERR_INVALID_PARAMETER)
        if subcommand == 1:
            return self._ctap_ok(cbor2.dumps({3: self.retries}, canonical=True))
        if subcommand == 2:
            public = self._key_agreement.public_key().public_numbers()
            key = {
                1: 2,
                3: -25,
                -1: 1,
                -2: public.x.to_bytes(32, "big"),
                -3: public.y.to_bytes(32, "big"),
            }
            return self._ctap_ok(cbor2.dumps({1: key}, canonical=True))
        if subcommand not in (3, 4, 5):
            return self._ctap_error(_CTAP_ERR_INVALID_COMMAND)
        if subcommand == 3 and self.pin is not None:
            return self._ctap_error(_CTAP_ERR_PIN_AUTH_INVALID)
        if subcommand != 3 and self.pin is None:
            return self._ctap_error(_CTAP_ERR_PIN_NOT_SET)
        if self.retries == 0:
            return self._ctap_error(_CTAP_ERR_PIN_BLOCKED)
        if self._consecutive_failures >= 3:
            return self._ctap_error(_CTAP_ERR_PIN_AUTH_BLOCKED)
        try:
            shared = self._shared_secret(request[3])
            if subcommand != 3:
                pin_hash_enc = request[6]
                if not isinstance(pin_hash_enc, bytes) or len(pin_hash_enc) != 16:
                    raise ValueError("invalid pinHashEnc")
            if subcommand in (3, 4):
                pin_auth = request[4]
                new_pin_enc = request[5]
                if not isinstance(pin_auth, bytes) or not isinstance(
                    new_pin_enc, bytes
                ):
                    raise ValueError("invalid PIN parameters")
                message = new_pin_enc + (request[6] if subcommand == 4 else b"")
                if not compare_digest(
                    pin_auth, hmac_digest(shared, message, "sha256")[:16]
                ):
                    return self._ctap_error(_CTAP_ERR_PIN_AUTH_INVALID)
            pin_hash = (
                self._crypt(shared, request[6], encrypt=False)
                if subcommand != 3
                else None
            )
        except (KeyError, TypeError, ValueError):
            return self._ctap_error(_CTAP_ERR_INVALID_PARAMETER)
        if subcommand != 3 and not compare_digest(
            pin_hash, sha256(self.pin).digest()[:16]
        ):
            self.retries -= 1
            self._consecutive_failures += 1
            self._authorized = False
            self._pin_token = token_bytes(32)
            self._key_agreement = generate_private_key(SECP256R1())
            error = (
                _CTAP_ERR_PIN_BLOCKED
                if self.retries == 0
                else (
                    _CTAP_ERR_PIN_AUTH_BLOCKED
                    if self._consecutive_failures >= 3
                    else _CTAP_ERR_PIN_INVALID
                )
            )
            return self._ctap_error(error)
        self.retries = 8
        self._consecutive_failures = 0
        if subcommand in (3, 4):
            try:
                new_pin = self._crypt(shared, request[5], encrypt=False).rstrip(b"\0")
            except ValueError:
                return self._ctap_error(_CTAP_ERR_INVALID_PARAMETER)
            try:
                decoded_pin = new_pin.decode()
            except UnicodeDecodeError:
                return self._ctap_error(_CTAP_ERR_PIN_POLICY)
            if len(decoded_pin) < 4 or len(new_pin) > 63 or b"\0" in new_pin:
                return self._ctap_error(_CTAP_ERR_PIN_POLICY)
            self.pin = new_pin
            self.disconnect()
            return self._ctap_ok(b"")
        self._authorized = True
        token = self._crypt(shared, self._pin_token, encrypt=True)
        return self._ctap_ok(cbor2.dumps({2: token}, canonical=True))

    def _credential_management(self, payload: bytes) -> bytes:
        request = self._decode_cbor_map(payload)
        if request is None:
            return self._ctap_error(_CTAP_ERR_INVALID_CBOR)
        try:
            subcommand = request[1]
            parameters = request.get(2)
        except KeyError:
            return self._ctap_error(_CTAP_ERR_INVALID_CBOR)
        if subcommand in (1, 2, 4) and not self._valid_management_auth(request):
            return self._ctap_error(_CTAP_ERR_PIN_AUTH_INVALID)

        discoverable = [c for c in self.credentials.values() if c.discoverable]
        if subcommand == 1:
            result = {1: len(discoverable), 2: max(0, 25 - len(discoverable))}
        elif subcommand == 2:
            rp_ids = list(dict.fromkeys(c.rp_id for c in discoverable))
            self._rp_enumeration = rp_ids[1:]
            self._cred_enumeration = []
            if not rp_ids:
                return self._ctap_error(_CTAP_ERR_NO_CREDENTIALS)
            result = self._rp_result(rp_ids[0], len(rp_ids))
        elif subcommand == 3:
            if not self._rp_enumeration:
                return self._ctap_error(_CTAP_ERR_NO_CREDENTIALS)
            result = self._rp_result(self._rp_enumeration.pop(0))
        elif subcommand == 4:
            if not isinstance(parameters, dict) or not isinstance(
                parameters.get(1), bytes
            ):
                return self._ctap_error(_CTAP_ERR_INVALID_PARAMETER)
            rp_hash = parameters[1]
            credentials = [
                c for c in discoverable if sha256(c.rp_id.encode()).digest() == rp_hash
            ]
            self._cred_enumeration = credentials[1:]
            self._rp_enumeration = []
            if not credentials:
                return self._ctap_error(_CTAP_ERR_NO_CREDENTIALS)
            result = self._credential_result(credentials[0], len(credentials))
        elif subcommand == 5:
            if not self._cred_enumeration:
                return self._ctap_error(_CTAP_ERR_NO_CREDENTIALS)
            result = self._credential_result(self._cred_enumeration.pop(0))
        else:
            return self._ctap_error(_CTAP_ERR_INVALID_COMMAND)
        return self._ctap_ok(cbor2.dumps(result, canonical=True))

    def _valid_management_auth(self, request: dict[object, object]) -> bool:
        protocol = request.get(3)
        supplied = request.get(4)
        if not self._authorized or protocol != 1 or not isinstance(supplied, bytes):
            return False
        data = bytes([request[1]])
        if request.get(2) is not None:
            data += cbor2.dumps(request[2], canonical=True)
        expected = hmac_digest(self._pin_token, data, "sha256")[:16]
        return compare_digest(supplied, expected)

    def _valid_pin_auth(
        self, protocol: object, supplied: object, client_data_hash: bytes
    ) -> bool:
        if not self._authorized or protocol != 1 or not isinstance(supplied, bytes):
            return False
        expected = hmac_digest(self._pin_token, client_data_hash, "sha256")[:16]
        return compare_digest(supplied, expected)

    def _rp_result(self, rp_id: str, count: int | None = None) -> dict[int, object]:
        result: dict[int, object] = {
            3: {"id": rp_id},
            4: sha256(rp_id.encode()).digest(),
        }
        if count is not None:
            result[5] = count
        return result

    @staticmethod
    def _credential_result(
        credential: Credential, count: int | None = None
    ) -> dict[int, object]:
        result: dict[int, object] = {
            6: {"id": credential.user_id},
            7: {"id": credential.credential_id, "type": "public-key"},
            8: {1: 1, 3: -8, -1: 6, -2: credential.public_key},
        }
        if count is not None:
            result[9] = count
        if credential.protection is not None:
            result[10] = credential.protection
        return result

    def _shared_secret(self, peer: object) -> bytes:
        if not isinstance(peer, dict):
            raise ValueError("invalid peer key")
        x, y = peer.get(-2), peer.get(-3)
        if not isinstance(x, bytes) or not isinstance(y, bytes):
            raise ValueError("invalid peer key")
        encoded = b"\x04" + x + y
        public = EllipticCurvePublicKey.from_encoded_point(SECP256R1(), encoded)
        return sha256(self._key_agreement.exchange(ECDH(), public)).digest()

    @staticmethod
    def _crypt(key: bytes, data: bytes, *, encrypt: bool) -> bytes:
        if not isinstance(data, bytes) or len(data) % 16:
            raise ValueError("invalid encrypted value")
        cipher = Cipher(ciphers.AES(key), modes.CBC(b"\x00" * 16))
        operation = cipher.encryptor() if encrypt else cipher.decryptor()
        return operation.update(data) + operation.finalize()

    def _find_credential(
        self, rp_id: str, allow_list: object, user_verified: bool
    ) -> Credential | None:
        if allow_list is None:
            return next(
                (
                    credential
                    for credential in self.credentials.values()
                    if credential.rp_id == rp_id
                    and credential.discoverable
                    and (user_verified or credential.protection not in (2, 3))
                ),
                None,
            )
        if not isinstance(allow_list, list):
            return None
        for descriptor in allow_list:
            if not isinstance(descriptor, dict) or not isinstance(
                descriptor.get("id"), bytes
            ):
                continue
            credential = self.credentials.get(descriptor["id"])
            if (
                credential is not None
                and credential.rp_id == rp_id
                and (user_verified or credential.protection != 3)
            ):
                return credential
        return None

    @staticmethod
    def _ctap_ok(payload: bytes) -> bytes:
        return response(_CTAP_OK + payload, SW_OK)

    @staticmethod
    def _ctap_error(code: bytes) -> bytes:
        return response(code, SW_OK)
