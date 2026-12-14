"""06's `Card` (plan/07-hardware-simulation/06-the-virtual-reader.md), driven with raw
APDU bytes rather than through vpcd's TCP framing -- the SELECT/chaining/`GET RESPONSE`
logic `Card.handle` owns lives above 05's responder, so it needs its own coverage
independent of `test_hardware_double_responder.py`'s applet-level tests. Path-hacked onto
`sys.path` for the same reason that file is: `hardware-double/reader/` imports nothing
from cryptid.

Chaining and `GET RESPONSE` were added once a real object (a PIV certificate via
`ykman piv certificates generate`) first needed to cross a short APDU's 256-byte limit --
see `Card`'s own docstring. These tests build that same shape synthetically, against the
PIV applet's GET/PUT DATA, rather than depending on a real certificate.
"""

import socket
import sys
import threading
from hashlib import sha256
from hmac import digest as hmac_digest
from io import BytesIO, StringIO
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import cbor2
from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDH,
    SECP256R1,
    EllipticCurvePublicKey,
    generate_private_key,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "hardware-double"))

from reader import client  # noqa: E402
from reader.client import Card  # noqa: E402
from responder.apdu import decode_ber_length, decode_tlv, encode_ber_length, tlv  # noqa: E402

SW_OK = b"\x90\x00"


class ReaderStartup(unittest.TestCase):
    def test_atr_timeout_closes_connection_without_running_command(self):
        stop = Mock()
        atr = Mock()
        atr.wait.return_value = False
        with (
            patch.object(client.socket, "create_connection") as connect,
            patch.object(client.threading, "Event", side_effect=[stop, atr]),
            patch.object(client.threading, "Thread") as thread,
            patch.object(client.subprocess, "run") as run,
            patch.object(client.sys, "stderr", new_callable=StringIO) as stderr,
        ):
            self.assertEqual(client.main(["--", "unused"]), 1)
        self.assertIn("timed out waiting for pcscd", stderr.getvalue())
        run.assert_not_called()
        stop.set.assert_called_once_with()
        connect.return_value.close.assert_called_once_with()
        thread.return_value.join.assert_called_once()

    def test_connect_vpcd_retries_connection_refused_until_connected(self):
        fake_sock = Mock()
        with (
            patch.object(
                client.socket,
                "create_connection",
                side_effect=[ConnectionRefusedError, ConnectionRefusedError, fake_sock],
            ) as connect,
            patch.object(client.time, "sleep") as sleep,
        ):
            self.assertIs(
                client._connect_vpcd("127.0.0.1", 35963, timeout=5), fake_sock
            )
        self.assertEqual(connect.call_count, 3)
        self.assertEqual(sleep.call_count, 2)

    def test_connect_vpcd_raises_connection_refused_after_deadline(self):
        with (
            patch.object(
                client.socket,
                "create_connection",
                side_effect=ConnectionRefusedError("refused"),
            ),
            patch.object(client.time, "monotonic", side_effect=[0.0, 0.5, 6.0]),
            patch.object(client.time, "sleep"),
        ):
            with self.assertRaises(ConnectionRefusedError):
                client._connect_vpcd("127.0.0.1", 35963, timeout=5.0)


def _select_openpgp(card):
    aid = bytes.fromhex("D27600012401")
    header = bytes([0x00, 0xA4, 0x04, 0x00, len(aid)])
    assert card.handle(header + aid) == SW_OK


def _select_piv(card):
    # SP 800-73-4 Appendix B's own AID. Unlike OpenPGP's, this SELECT answers with a body
    # of its own -- the Application Property Template -- so only the status word is
    # checked here; `PIVSelect` in the responder's tests covers the template's shape.
    aid = bytes.fromhex("A000000308000010000100")
    header = bytes([0x00, 0xA4, 0x04, 0x00, len(aid)])
    assert card.handle(header + aid)[-2:] == SW_OK


def _select_ctap(card):
    aid = bytes.fromhex("A0000006472F0001")
    header = bytes([0x00, 0xA4, 0x04, 0x00, len(aid)])
    return card.handle(header + aid)


class DeviceInfo(unittest.TestCase):
    def test_firmware_agrees_across_applets(self):
        card = Card()
        firmware = bytes([5, 4, 3])
        self.assertEqual(
            card.handle(bytes.fromhex("00A4040008A000000527471117")), b"5.4.3" + SW_OK
        )
        info = card.handle(bytes.fromhex("001D0000"))
        self.assertEqual(info[-2:], SW_OK)
        self.assertEqual(dict(decode_tlv(info[1:-2]))[0x05], firmware)
        self.assertEqual(
            card.handle(bytes.fromhex("00A4040007A0000005272001")),
            firmware + bytes(3) + SW_OK,
        )
        _select_piv(card)
        self.assertEqual(card.handle(bytes.fromhex("00FD0000")), firmware + SW_OK)
        _select_openpgp(card)
        self.assertEqual(card.handle(bytes.fromhex("00F10000")), firmware + SW_OK)


def _ctap(card, command, request):
    payload = bytes([command]) + cbor2.dumps(request, canonical=True)
    assert len(payload) < 256
    return card.handle(bytes([0x80, 0x10, 0x00, 0x00, len(payload)]) + payload)


def _pin_request(card, pin=b"123456", subcommand=5, new_pin=None):
    agreement_reply = _ctap(card, 0x06, {1: 1, 2: 2})
    authenticator_key = cbor2.loads(agreement_reply[1:-2])[1]
    client_private = generate_private_key(SECP256R1())
    client_public = client_private.public_key().public_numbers()
    peer = EllipticCurvePublicKey.from_encoded_point(
        SECP256R1(),
        b"\x04" + authenticator_key[-2] + authenticator_key[-3],
    )
    shared = sha256(client_private.exchange(ECDH(), peer)).digest()
    encryptor = Cipher(algorithms.AES(shared), modes.CBC(b"\x00" * 16)).encryptor()
    pin_hash_enc = encryptor.update(sha256(pin).digest()[:16])
    request = {
        1: 1,
        2: subcommand,
        3: {
            1: 2,
            3: -25,
            -1: 1,
            -2: client_public.x.to_bytes(32, "big"),
            -3: client_public.y.to_bytes(32, "big"),
        },
        6: pin_hash_enc,
    }
    if new_pin is not None:
        encryptor = Cipher(algorithms.AES(shared), modes.CBC(b"\x00" * 16)).encryptor()
        request[5] = encryptor.update(new_pin.ljust(64, b"\0"))
        message = request[5]
        if subcommand == 3:
            del request[6]
        else:
            message += request[6]
        request[4] = hmac_digest(shared, message, "sha256")[:16]
    return request, shared


def _pin_token(card, pin=b"123456"):
    request, shared = _pin_request(card, pin)
    token_enc = cbor2.loads(_ctap(card, 0x06, request)[1:-2])[2]
    decryptor = Cipher(algorithms.AES(shared), modes.CBC(b"\x00" * 16)).decryptor()
    return decryptor.update(token_enc)


def _authenticate_management_key(card):
    witness_request = card.handle(
        bytes([0x00, 0x87, 0x03, 0x9B, 0x04]) + b"\x7c\x02\x80\x00"
    )
    # The double's own deterministic witness (piv.py's own comment): bytes(range(1, 9)).
    from responder.des import triple_des_ecb_decrypt

    default_key = bytes.fromhex("010203040506070801020304050607080102030405060708")
    encrypted_witness = witness_request[4:12]
    witness = triple_des_ecb_decrypt(encrypted_witness, default_key)
    challenge = bytes(range(1, 9))
    body = b"\x7c\x14\x80\x08" + witness + b"\x81\x08" + challenge
    reply = card.handle(bytes([0x00, 0x87, 0x03, 0x9B, len(body)]) + body)
    assert reply[-2:] == SW_OK, reply


def _put_data(card, object_id: bytes, value: bytes) -> bytes:
    body = tlv(0x5C, object_id) + tlv(0x53, value)
    header = bytes([0x00, 0xDB, 0x3F, 0xFF])
    if len(body) < 0x80:
        return card.handle(header + bytes([len(body)]) + body)
    # Chain: the first N-1 short APDUs carry a block each with CLA bit '10' set (more
    # blocks follow); the last carries the remainder with the bit clear.
    chunk_size = 200
    chunks = [body[i : i + chunk_size] for i in range(0, len(body), chunk_size)]
    reply = b""
    for chunk in chunks[:-1]:
        chained_header = bytes([0x10, 0xDB, 0x3F, 0xFF])
        reply = card.handle(chained_header + bytes([len(chunk)]) + chunk)
        assert reply == SW_OK, reply
    last = chunks[-1]
    reply = card.handle(header + bytes([len(last)]) + last)
    return reply


def _get_data(card, object_id: bytes) -> bytes:
    request = tlv(0x5C, object_id)
    header = bytes([0x00, 0xCB, 0x3F, 0xFF])
    full = header + bytes([len(request)]) + request + bytes([0x00])
    reply = card.handle(full)
    data = b""
    while reply[-2] == 0x61:
        data += reply[:-2]
        # The SW2 byte is itself a wire-form Le ('00' meaning 256, same convention as a
        # short APDU's own Le) -- pass it straight through as the next GET RESPONSE's Le.
        reply = card.handle(bytes([0x00, 0xC0, 0x00, 0x00, reply[-1]]))
    return data + reply


class CTAPSelection(unittest.TestCase):
    def test_select_advertises_the_ctap2_version(self):
        card = Card()

        self.assertEqual(_select_ctap(card), b"FIDO_2_0\x90\x00")

    def test_get_info_advertises_supported_capabilities(self):
        card = Card()
        _select_ctap(card)

        reply = card.handle(bytes([0x80, 0x10, 0x00, 0x00, 0x01, 0x04]))

        self.assertEqual(reply[0], 0x00)
        self.assertEqual(reply[-2:], SW_OK)
        self.assertEqual(
            cbor2.loads(reply[1:-2]),
            {
                1: ["FIDO_2_0", "FIDO_2_1"],
                2: ["credProtect"],
                3: b"\x00" * 16,
                4: {
                    "rk": True,
                    "up": True,
                    "clientPin": True,
                    "credMgmt": True,
                },
                6: [1],
            },
        )

    def test_make_credential_stores_an_ed25519_credential(self):
        card = Card()
        _select_ctap(card)
        token = _pin_token(card)
        client_data_hash = b"\x01" * 32
        request = cbor2.dumps(
            {
                1: client_data_hash,
                2: {"id": "ssh:"},
                3: {"id": b"alice"},
                4: [{"alg": -8, "type": "public-key"}],
                8: hmac_digest(token, client_data_hash, "sha256")[:16],
                9: 1,
            },
            canonical=True,
        )

        reply = card.handle(
            bytes([0x80, 0x10, 0x00, 0x00, len(request) + 1, 0x01]) + request
        )

        self.assertEqual(reply[0], 0x00)
        self.assertEqual(reply[-2:], SW_OK)
        result = cbor2.loads(reply[1:-2])
        self.assertEqual(result[1], "none")
        credential_id_length = int.from_bytes(result[2][53:55], "big")
        credential_id = result[2][55 : 55 + credential_id_length]
        self.assertIn(credential_id, card.ctap.credentials)

        client_data_hash = b"\x02" * 32
        assertion_request = cbor2.dumps(
            {
                1: "ssh:",
                2: client_data_hash,
                3: [{"id": credential_id, "type": "public-key"}],
            },
            canonical=True,
        )
        assertion_reply = card.handle(
            bytes([0x80, 0x10, 0x00, 0x00, len(assertion_request) + 1, 0x02])
            + assertion_request
        )

        self.assertEqual(assertion_reply[0], 0x00)
        assertion = cbor2.loads(assertion_reply[1:-2])
        card.ctap.credentials[credential_id].private_key.public_key().verify(
            assertion[3], assertion[2] + client_data_hash
        )

        for rejected_request in (
            {1: "ssh:wrong", 2: client_data_hash},
            {1: "ssh:", 2: client_data_hash},  # no allow list for this nonresident key
            {
                1: "ssh:",
                2: client_data_hash,
                3: [{"id": b"unknown", "type": "public-key"}],
            },
        ):
            payload = cbor2.dumps(rejected_request, canonical=True)
            rejected = card.handle(
                bytes([0x80, 0x10, 0x00, 0x00, len(payload) + 1, 0x02]) + payload
            )
            self.assertEqual(rejected, b"\x2e\x90\x00")

    def test_make_credential_returns_requested_credential_protection(self):
        card = Card()
        _select_ctap(card)
        token = _pin_token(card)
        client_data_hash = b"\x01" * 32
        request = cbor2.dumps(
            {
                1: client_data_hash,
                2: {"id": "ssh:test"},
                3: {"id": b"alice"},
                4: [{"alg": -8, "type": "public-key"}],
                6: {"credProtect": 2},
                7: {"rk": True},
                8: hmac_digest(token, client_data_hash, "sha256")[:16],
                9: 1,
            },
            canonical=True,
        )
        reply = card.handle(
            bytes([0x80, 0x10, 0x00, 0x00, len(request) + 1, 0x01]) + request
        )

        self.assertEqual(reply[0], 0x00)
        auth_data = cbor2.loads(reply[1:-2])[2]
        credential_id_length = int.from_bytes(auth_data[53:55], "big")
        credential_id = auth_data[55 : 55 + credential_id_length]
        credential = card.ctap.credentials[credential_id]
        self.assertTrue(credential.discoverable)
        self.assertEqual(credential.protection, 2)

        decoder = cbor2.CBORDecoder(BytesIO(auth_data[55 + credential_id_length :]))
        decoder.decode()  # COSE public key
        self.assertEqual(decoder.decode(), {"credProtect": 2})

    def test_client_pin_authorizes_resident_credential_enumeration(self):
        card = Card()
        _select_ctap(card)
        token = _pin_token(card)
        self.assertEqual(len(token), 32)

        client_data_hash = b"\x01" * 32
        make_request = {
            1: client_data_hash,
            2: {"id": "ssh:test"},
            3: {"id": b"alice"},
            4: [{"alg": -8, "type": "public-key"}],
            6: {"credProtect": 2},
            7: {"rk": True},
            8: hmac_digest(token, client_data_hash, "sha256")[:16],
            9: 1,
        }
        self.assertEqual(_ctap(card, 0x01, make_request)[0], 0x00)

        rp_command = bytes([2])
        rp_request = {
            1: 2,
            3: 1,
            4: hmac_digest(token, rp_command, "sha256")[:16],
        }
        rp_reply = _ctap(card, 0x0A, rp_request)
        self.assertEqual(rp_reply[0], 0x00)
        rp = cbor2.loads(rp_reply[1:-2])
        self.assertEqual(rp[3], {"id": "ssh:test"})
        self.assertEqual(rp[5], 1)

        parameters = {1: rp[4]}
        credential_command = bytes([4]) + cbor2.dumps(parameters, canonical=True)
        credential_request = {
            1: 4,
            2: parameters,
            3: 1,
            4: hmac_digest(token, credential_command, "sha256")[:16],
        }
        credential_reply = _ctap(card, 0x0A, credential_request)
        self.assertEqual(credential_reply[0], 0x00)
        credential = cbor2.loads(credential_reply[1:-2])
        self.assertEqual(credential[6], {"id": b"alice"})
        self.assertEqual(credential[7]["type"], "public-key")
        self.assertEqual(credential[8][3], -8)
        self.assertEqual(credential[9], 1)
        self.assertEqual(credential[10], 2)

    def test_credential_enumeration_rejects_invalid_pin_auth(self):
        card = Card()
        _select_ctap(card)

        self.assertEqual(
            _ctap(card, 0x0A, {1: 2, 3: 1, 4: b"\x00" * 16}),
            b"\x33\x90\x00",
        )

    def test_verify_required_credential_requires_valid_pin_proofs(self):
        card = Card()
        _select_ctap(card)
        token = _pin_token(card)
        client_data_hash = b"\x03" * 32
        base_make_request = {
            1: client_data_hash,
            2: {"id": "ssh:verified"},
            3: {"id": b"alice"},
            4: [{"alg": -8, "type": "public-key"}],
            6: {"credProtect": 3},
            7: {"rk": True},
        }

        self.assertEqual(_ctap(card, 0x01, base_make_request), b"\x36\x90\x00")
        invalid_make_request = base_make_request | {8: b"\x00" * 16, 9: 1}
        self.assertEqual(_ctap(card, 0x01, invalid_make_request), b"\x33\x90\x00")
        make_request = base_make_request | {
            8: hmac_digest(token, client_data_hash, "sha256")[:16],
            9: 1,
        }
        make_reply = _ctap(card, 0x01, make_request)
        self.assertEqual(make_reply[0], 0x00)
        auth_data = cbor2.loads(make_reply[1:-2])[2]
        self.assertEqual(auth_data[32] & 0x04, 0x04)
        credential_id_length = int.from_bytes(auth_data[53:55], "big")
        credential_id = auth_data[55 : 55 + credential_id_length]

        assertion_hash = b"\x04" * 32
        base_assertion_request = {
            1: "ssh:verified",
            2: assertion_hash,
            3: [{"id": credential_id, "type": "public-key"}],
        }
        self.assertEqual(_ctap(card, 0x02, base_assertion_request), b"\x2e\x90\x00")
        invalid_assertion_request = base_assertion_request | {
            6: b"\x00" * 16,
            7: 1,
        }
        self.assertEqual(_ctap(card, 0x02, invalid_assertion_request), b"\x33\x90\x00")
        assertion_request = base_assertion_request | {
            6: hmac_digest(token, assertion_hash, "sha256")[:16],
            7: 1,
        }
        assertion_reply = _ctap(card, 0x02, assertion_request)
        self.assertEqual(assertion_reply[0], 0x00)
        assertion = cbor2.loads(assertion_reply[1:-2])
        self.assertEqual(assertion[2][32] & 0x04, 0x04)
        card.ctap.credentials[credential_id].private_key.public_key().verify(
            assertion[3], assertion[2] + assertion_hash
        )

    def test_unsupported_ctap_command_returns_ctap_error(self):
        card = Card()
        _select_ctap(card)

        self.assertEqual(
            card.handle(bytes([0x80, 0x10, 0x00, 0x00, 0x01, 0xFF])), b"\x01\x90\x00"
        )


class AppletSelection(unittest.TestCase):
    def test_select_clears_verified_pin_on_same_or_different_applet(self):
        for select_another_applet in (False, True):
            with self.subTest(switch=select_another_applet):
                card = Card()
                _select_piv(card)
                verify = bytes.fromhex("0020008008") + b"123456\xff\xff"
                self.assertEqual(card.handle(verify), SW_OK)
                if select_another_applet:
                    _select_openpgp(card)
                _select_piv(card)
                self.assertEqual(card.handle(bytes.fromhex("00200080")), b"\x63\xc3")

    def test_piv_serial_matches_the_double_after_metadata_version_upgrade(self):
        card = Card()
        aid = bytes.fromhex("A000000308000010000100")
        self.assertEqual(
            card.handle(b"\x00\xa4\x04\x00" + bytes([len(aid)]) + aid)[-2:], SW_OK
        )
        self.assertEqual(
            card.handle(bytes.fromhex("00F8000000")),
            (12345678).to_bytes(4, "big") + SW_OK,
        )

    def test_openpgp_commands_do_not_fall_through_to_otp_selection(self):
        card = Card()
        _select_openpgp(card)

        reply = card.handle(bytes.fromhex("00CA006E00"))

        self.assertEqual(reply[-2:], SW_OK)
        self.assertEqual(reply[0], 0x6E)
        self.assertIn(bytes.fromhex("D276000124010304F5F5123456780000"), reply)


class BerLength(unittest.TestCase):
    def test_short_form_round_trips(self):
        self.assertEqual(encode_ber_length(0), b"\x00")
        self.assertEqual(encode_ber_length(127), b"\x7f")
        self.assertEqual(decode_ber_length(b"\x7f" + b"x" * 200), (127, b"x" * 200))

    def test_long_form_round_trips(self):
        self.assertEqual(encode_ber_length(289), b"\x82\x01\x21")
        self.assertEqual(
            decode_ber_length(b"\x82\x01\x21" + b"y" * 289), (289, b"y" * 289)
        )

    def test_one_byte_long_form(self):
        self.assertEqual(encode_ber_length(200), b"\x81\xc8")
        self.assertEqual(decode_ber_length(b"\x81\xc8" + b"z" * 200), (200, b"z" * 200))


class CommandChainingAndGetResponse(unittest.TestCase):
    def test_a_chained_put_data_is_reassembled_before_reaching_the_applet(self):
        """The claim `Card`'s own docstring makes: a PUT DATA body too long for one short
        APDU, sent as several chained blocks, lands as one write -- exactly the shape a
        real PIV certificate (~289 bytes) needs."""
        card = Card()
        _select_piv(card)
        _authenticate_management_key(card)
        certificate = bytes(range(256)) * 2  # 512 bytes, well past one short APDU
        object_id = bytes([0x5F, 0xC1, 0x05])  # slot 9A's certificate object
        reply = _put_data(card, object_id, certificate)
        self.assertEqual(reply, SW_OK)

    def test_a_long_reply_is_drained_through_get_response(self):
        """The other half: an object PUT DATA wrote that's too long for one short APDU
        reply comes back correctly through repeated GET RESPONSE calls."""
        card = Card()
        _select_piv(card)
        _authenticate_management_key(card)
        certificate = bytes(range(256)) + bytes(range(64))  # 320 bytes
        object_id = bytes([0x5F, 0xC1, 0x05])
        self.assertEqual(_put_data(card, object_id, certificate), SW_OK)

        full = _get_data(card, object_id)
        self.assertEqual(full[-2:], SW_OK)
        body = full[:-2]
        # '53 82 01 40 <320 bytes>': tag, long-form length, then the certificate itself.
        self.assertEqual(body[0], 0x53)
        length, value = decode_ber_length(body[1:])
        self.assertEqual(length, len(certificate))
        self.assertEqual(value, certificate)

    def test_select_mid_chain_drops_the_partial_chain_rather_than_splicing_it(self):
        card = Card()
        _select_piv(card)
        chained_header = bytes([0x10, 0xDB, 0x3F, 0xFF])
        partial = b"\x5c\x03\x5f\xc1\x05"
        reply = card.handle(chained_header + bytes([len(partial)]) + partial)
        self.assertEqual(reply, SW_OK)
        # Re-selecting (not chained) should not resume the partial write.
        _select_piv(card)
        self.assertIsNone(card._chain_header)
        self.assertEqual(card._chain_data, b"")

    def test_a_short_reply_is_returned_directly_without_get_response(self):
        card = Card()
        _select_piv(card)
        reply = card.handle(bytes([0x00, 0xFD, 0x00, 0x00]))  # GET VERSION
        self.assertEqual(reply[-2:], SW_OK)
        self.assertLess(len(reply), 256)

    def test_more_than_256_remaining_bytes_reports_61_00_not_modulo_256(self):
        card = Card()
        _select_piv(card)
        _authenticate_management_key(card)
        # 520-byte object + 4-byte 53/82 wrapper = 524 bytes; first 256 leaves 268 (>256).
        payload = bytes(i % 256 for i in range(520))
        object_id = bytes([0x5F, 0xC1, 0x05])
        self.assertEqual(_put_data(card, object_id, payload), SW_OK)

        request = tlv(0x5C, object_id)
        first = card.handle(
            bytes([0x00, 0xCB, 0x3F, 0xFF, len(request)]) + request + b"\x00"
        )
        self.assertEqual(len(first[:-2]), 256)
        self.assertEqual(first[-2:], b"\x61\x00")

        second = card.handle(bytes([0x00, 0xC0, 0x00, 0x00, 0x00]))
        self.assertEqual(len(second[:-2]), 256)
        self.assertEqual(second[-2:], b"\x61\x0c")

        third = card.handle(bytes([0x00, 0xC0, 0x00, 0x00, 0x0C]))
        self.assertEqual(third[-2:], SW_OK)
        full_body = first[:-2] + second[:-2] + third[:-2]
        self.assertEqual(full_body[0], 0x53)
        length, value = decode_ber_length(full_body[1:])
        self.assertEqual(length, len(payload))
        self.assertEqual(value, payload)

    def test_initial_le_caps_first_chunk_and_queues_remainder(self):
        card = Card()
        _select_piv(card)
        _authenticate_management_key(card)
        payload = b"A" * 40
        object_id = bytes([0x5F, 0xC1, 0x05])
        self.assertEqual(_put_data(card, object_id, payload), SW_OK)

        request = tlv(0x5C, object_id)
        first = card.handle(
            bytes([0x00, 0xCB, 0x3F, 0xFF, len(request)]) + request + bytes([10])
        )
        self.assertEqual(len(first[:-2]), 10)
        self.assertEqual(first[-2:], b"\x61\x20")  # 32 bytes remaining (42 - 10)

        rest = card.handle(bytes([0x00, 0xC0, 0x00, 0x00, 0x20]))
        self.assertEqual(rest[-2:], SW_OK)
        self.assertEqual(first[:-2] + rest[:-2], tlv(0x53, payload))


class CardDispatchHardening(unittest.TestCase):
    def test_aid_matching_rejects_short_prefixes_and_invalid_suffixes(self):
        card = Card()
        # 1-byte prefix and arbitrary PIV/CTAP/OTP/Management suffixes must fail.
        for bad_aid in (
            b"\xa0",
            b"\xd2\x76\x00\x01",
            bytes.fromhex("A000000308000010000100FF"),
            bytes.fromhex("A0000006472F000100"),
            bytes.fromhex("A000000527200100"),
            bytes.fromhex("A00000052747111700"),
            bytes.fromhex("D27600012401") + b"\x00" * 11,  # 17 bytes (>16)
        ):
            with self.subTest(bad_aid=bad_aid.hex()):
                reply = card.handle(
                    bytes([0x00, 0xA4, 0x04, 0x00, len(bad_aid)]) + bad_aid
                )
                self.assertEqual(reply, b"\x6a\x82")

        # 5-byte PIV RID and 16-byte OpenPGP AID are accepted.
        self.assertEqual(card.handle(bytes.fromhex("00A4040005A000000308"))[-2:], SW_OK)
        openpgp_16 = bytes.fromhex("D276000124010304F5F5123456780000")
        self.assertEqual(card.handle(b"\x00\xa4\x04\x00\x10" + openpgp_16), SW_OK)

    def test_malformed_apdu_framing_returns_wrong_length(self):
        card = Card()
        for raw in (
            b"\x00\xa4\x04",
            b"\x00\xa4\x04\x00\x00\x00",
            b"\x00\xa4\x04\x00\x05\x01",
        ):
            self.assertEqual(card.handle(raw), b"\x67\x00")

    def test_non_zero_cla_does_not_trigger_card_select_or_get_response(self):
        card = Card()
        _select_piv(card)
        self.assertEqual(
            card.handle(bytes.fromhex("80A4040006D27600012401")), b"\x6d\x00"
        )
        self.assertIs(card.selected, card.piv)
        self.assertEqual(card.handle(bytes.fromhex("80C0000000")), b"\x6d\x00")

    def test_card_reset_calls_management_deselect_and_vpcd_power_cycles_reset_card(
        self,
    ):
        card = Card()
        card.management.deselect = Mock()
        card.reset()
        card.management.deselect.assert_called_once_with()

        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        card = Card()
        _select_piv(card)
        card.handle(bytes.fromhex("0020008008") + b"123456\xff\xff")
        self.assertTrue(card.piv.pin_verified)

        stop = threading.Event()
        atr = threading.Event()
        worker = threading.Thread(target=client.serve, args=(card, right, stop, atr))
        worker.start()
        try:
            client.send_frame(left, bytes([client.VPCD_CTRL_OFF]))
            client.send_frame(left, bytes([client.VPCD_CTRL_ATR]))
            self.assertEqual(client.recv_frame(left), client.ATR)
            self.assertIsNone(card.selected)
            self.assertFalse(card.piv.pin_verified)

            _select_piv(card)
            card.handle(bytes.fromhex("0020008008") + b"123456\xff\xff")
            self.assertTrue(card.piv.pin_verified)

            client.send_frame(left, bytes([client.VPCD_CTRL_ON]))
            client.send_frame(left, bytes([client.VPCD_CTRL_ATR]))
            self.assertEqual(client.recv_frame(left), client.ATR)
            self.assertIsNone(card.selected)
            self.assertFalse(card.piv.pin_verified)
        finally:
            stop.set()
            left.close()
            worker.join(timeout=2)
        self.assertFalse(worker.is_alive())

    def test_chained_put_data_over_1400_bytes_and_piv_object_limits(self):
        card = Card()
        _select_piv(card)
        _authenticate_management_key(card)
        payload = bytes(range(256)) * 6  # 1,536 bytes (> 1,400 bytes, like tagpq data)
        object_id = bytes([0x5F, 0xA1, 0x82])
        self.assertEqual(_put_data(card, object_id, payload), SW_OK)

        full = _get_data(card, object_id)
        self.assertEqual(full[-2:], SW_OK)
        length, value = decode_ber_length(full[1:-2])
        self.assertEqual(length, len(payload))
        self.assertEqual(value, payload)

        # Oversized (>3052 bytes) and non-5Fxxxx object IDs are refused like YubiKey 5.
        self.assertEqual(_put_data(card, object_id, b"A" * 3053), b"\x6a\x80")
        self.assertEqual(_put_data(card, bytes([0x5E, 0x01, 0x02]), b"ok"), b"\x6a\x80")

        # Short (<6 byte) PIN changes are refused.
        short_pin = b"123456\xff\xff" + b"1234\xff\xff\xff\xff"
        self.assertEqual(
            card.handle(bytes([0x00, 0x24, 0x00, 0x80, len(short_pin)]) + short_pin),
            b"\x6a\x80",
        )

    def test_serve_catches_unexpected_card_error_and_returns_6f00(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        card = Card()
        card.handle = Mock(side_effect=RuntimeError("synthetic boom"))
        stop = threading.Event()
        atr = threading.Event()
        worker = threading.Thread(target=client.serve, args=(card, right, stop, atr))
        worker.start()
        try:
            client.send_frame(left, bytes.fromhex("00F8000000"))
            self.assertEqual(client.recv_frame(left), b"\x6f\x00")
        finally:
            stop.set()
            left.close()
            worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
