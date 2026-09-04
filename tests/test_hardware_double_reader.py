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

import sys
from io import BytesIO
import unittest
from pathlib import Path

import cbor2

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "hardware-double"))

from reader.client import Card  # noqa: E402
from responder.apdu import decode_ber_length, encode_ber_length, tlv  # noqa: E402

SW_OK = b"\x90\x00"


def _select_piv(card):
    # SP 800-73-4 Appendix B's own AID.
    aid = bytes.fromhex("A000000308000010000100")
    header = bytes([0x00, 0xA4, 0x04, 0x00, len(aid)])
    assert card.handle(header + aid) == SW_OK


def _select_ctap(card):
    aid = bytes.fromhex("A0000006472F0001")
    header = bytes([0x00, 0xA4, 0x04, 0x00, len(aid)])
    return card.handle(header + aid)


def _authenticate_management_key(card):
    witness_request = card.handle(
        bytes([0x00, 0x87, 0x03, 0x9B, 0x04]) + b"\x7c\x02\x80\x00"
    )
    # The double's own deterministic witness (piv.py's own comment): bytes(range(1, 9)).
    from responder.des import triple_des_ecb_decrypt, triple_des_ecb_encrypt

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
                1: ["FIDO_2_0"],
                2: ["credProtect"],
                3: b"\x00" * 16,
                4: {"rk": True, "up": True},
            },
        )

    def test_make_credential_stores_an_ed25519_credential(self):
        card = Card()
        _select_ctap(card)
        request = cbor2.dumps(
            {
                1: b"\x01" * 32,
                2: {"id": "ssh:"},
                3: {"id": b"alice"},
                4: [{"alg": -8, "type": "public-key"}],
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
        request = cbor2.dumps(
            {
                1: b"\x01" * 32,
                2: {"id": "ssh:test"},
                3: {"id": b"alice"},
                4: [{"alg": -8, "type": "public-key"}],
                6: {"credProtect": 2},
                7: {"rk": True},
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

    def test_unsupported_ctap_command_returns_ctap_error(self):
        card = Card()
        _select_ctap(card)

        self.assertEqual(
            card.handle(bytes([0x80, 0x10, 0x00, 0x00, 0x01, 0xFF])), b"\x01\x90\x00"
        )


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
