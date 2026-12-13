"""Tier two's responder (plan/07-hardware-simulation/05-the-applet-responder.md), driven
directly with raw command APDUs -- no socket, no `pcscd`, no namespace. This is the
package this file exists to gate: `hardware-double/responder/` imports nothing from
cryptid, so this test file is the one place that path-hacks it onto `sys.path` rather
than the responder depending on cryptid's `PYTHONPATH` convention itself. It runs
alongside cryptid's own tests under `checks.unit` (`tests/` is the discovery root either
way), which is the constraint the task note draws: the responder's *code* may not import
cryptid, not that its *tests* can't share a test runner with cryptid's.

The three claims tier one cannot make, per the task file: a sequence leaves the applet
holding a subkey, a retry counter decrements and then blocks, a reset destroys key
material. Each has its own test below; the rest are shape/spec-conformance tests that
make the APDU-shape claim in each module's docstring checkable rather than asserted.
"""

import sys
import unittest
from hashlib import sha256
from hmac import digest as hmac_digest
from pathlib import Path
from unittest.mock import Mock

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDH,
    SECP256R1,
    EllipticCurvePublicKey,
    generate_private_key,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from yubikit.openpgp import ApplicationRelatedData

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "hardware-double"))

from responder import CommandAPDU, CTAPApplet, OpenPGPApplet, PIVApplet  # noqa: E402
from responder.apdu import decode_tlv, sw_retries_remaining, tlv  # noqa: E402
from responder.des import (  # noqa: E402
    triple_des_ecb_decrypt,
    triple_des_ecb_encrypt,
)

SW_OK = b"\x90\x00"
SW_INCORRECT_PARAMETERS = b"\x6a\x80"


def _c(cla, ins, p1, p2, data=b""):
    return CommandAPDU(cla, ins, p1, p2, data)


class TripleDES(unittest.TestCase):
    def test_known_des_vector_with_three_identical_keys(self):
        key = bytes.fromhex("133457799BBCDFF1") * 3
        plain = bytes.fromhex("0123456789ABCDEF")
        encrypted = bytes.fromhex("85E813540F0AB405")
        self.assertEqual(triple_des_ecb_encrypt(plain, key), encrypted)
        self.assertEqual(triple_des_ecb_decrypt(encrypted, key), plain)

    def test_rejects_partial_blocks_and_wrong_key_sizes(self):
        for operation in (triple_des_ecb_encrypt, triple_des_ecb_decrypt):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(ValueError, "whole 8-byte blocks"):
                    operation(b"partial", bytes(24))
                for size in (0, 8, 16, 25):
                    with self.assertRaisesRegex(ValueError, "24-byte"):
                        operation(bytes(8), bytes(size))

    def test_encrypt_then_decrypt_round_trips(self):
        key = bytes(range(24))
        plaintext = b"12345678"
        ciphertext = triple_des_ecb_encrypt(plaintext, key)
        self.assertNotEqual(ciphertext, plaintext)
        self.assertEqual(triple_des_ecb_decrypt(ciphertext, key), plaintext)


class OpenPGPVerify(unittest.TestCase):
    def test_correct_pin_verifies(self):
        applet = OpenPGPApplet()
        self.assertEqual(applet.handle(_c(0x00, 0x20, 0x00, 0x82, b"123456")), SW_OK)

    def test_retry_counter_decrements_then_blocks(self):
        """One of the two claims tier one cannot make: a retry counter decrements on a
        bad PIN and then blocks the password once exhausted."""
        applet = OpenPGPApplet()
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x82, b"000000")), b"\x63\xc2"
        )
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x82, b"000000")), b"\x63\xc1"
        )
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x82, b"000000")), b"\x69\x83"
        )
        # Blocked stays blocked even against the correct PIN.
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x82, b"123456")), b"\x69\x83"
        )

    def test_wrong_length_reports_remaining_retries_without_data(self):
        applet = OpenPGPApplet()
        self.assertEqual(applet.handle(_c(0x00, 0x20, 0x00, 0x82)), b"\x63\xc3")

    def test_user_verification_modes_are_independent_but_share_retries(self):
        applet = OpenPGPApplet()
        self.assertEqual(applet.handle(_c(0, 0x20, 0, 0x81, b"123456")), SW_OK)
        self.assertEqual(applet.handle(_c(0, 0x20, 0, 0x82)), b"\x63\xc3")
        self.assertEqual(applet.handle(_c(0, 0x20, 0, 0x82, b"000000")), b"\x63\xc2")
        self.assertEqual(applet.handle(_c(0, 0x20, 0, 0x81)), b"\x63\xc2")


class OpenPGPChangeReferenceData(unittest.TestCase):
    def test_refuses_short_replacements_without_changing_the_pin(self):
        for mode, original in ((0x81, b"123456"), (0x83, b"12345678")):
            with self.subTest(mode=mode):
                applet = OpenPGPApplet()
                reply = applet.handle(_c(0, 0x24, 0, mode, original + b"1"))
                self.assertEqual(reply, SW_INCORRECT_PARAMETERS)
                self.assertEqual(applet.handle(_c(0, 0x20, 0, mode, original)), SW_OK)

    def test_user_pin_change_then_new_pin_verifies(self):
        applet = OpenPGPApplet()
        self.assertEqual(
            applet.handle(_c(0x00, 0x24, 0x00, 0x81, b"123456654321")),
            SW_OK,
        )
        self.assertEqual(applet.handle(_c(0x00, 0x20, 0x00, 0x82, b"654321")), SW_OK)

    def test_admin_pin_change_then_new_pin_verifies(self):
        applet = OpenPGPApplet()
        self.assertEqual(
            applet.handle(_c(0x00, 0x24, 0x00, 0x83, b"1234567887654321")),
            SW_OK,
        )
        self.assertEqual(applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"87654321")), SW_OK)


class OpenPGPFactoryReset(unittest.TestCase):
    def test_reset_destroys_key_material(self):
        """The second claim tier one cannot make: a reset destroys key material -- here,
        a subkey generated before the reset is gone after it."""
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        applet.handle(_c(0x00, 0x47, 0x80, 0x00, bytes([0xB6, 0x00])))
        self.assertTrue(applet.subkeys["sig"])

        self.assertEqual(applet.handle(_c(0x00, 0xE6, 0x00, 0x00)), SW_OK)
        self.assertEqual(applet.handle(_c(0, 0x47, 0x81, 0, b"\xb6\x00")), b"\x69\x85")
        self.assertEqual(applet.handle(_c(0x00, 0x44, 0x00, 0x00)), SW_OK)

        self.assertEqual(applet.subkeys, {})
        self.assertEqual(applet.handle(_c(0x00, 0x20, 0x00, 0x82, b"123456")), SW_OK)

    def test_terminate_df_without_admin_pin_is_refused(self):
        applet = OpenPGPApplet()
        self.assertEqual(applet.handle(_c(0x00, 0xE6, 0x00, 0x00)), b"\x69\x82")

    def test_terminate_df_is_allowed_once_admin_pin_is_blocked(self):
        applet = OpenPGPApplet()
        for _ in range(3):
            applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"wrong"))
        self.assertTrue(applet.pw3.blocked())
        self.assertEqual(applet.handle(_c(0x00, 0xE6, 0x00, 0x00)), SW_OK)


class OpenPGPKeyGeneration(unittest.TestCase):
    def test_leaves_the_applet_holding_a_subkey(self):
        """The third claim tier one cannot make: a sequence leaves the applet holding a
        subkey."""
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        self.assertEqual(
            applet.handle(_c(0x00, 0x47, 0x80, 0x00, bytes([0xB6, 0x00])))[-2:],
            SW_OK,
        )
        self.assertEqual(applet.subkeys, {"sig": True})

    def test_refused_without_admin_pin(self):
        applet = OpenPGPApplet()
        self.assertEqual(
            applet.handle(_c(0x00, 0x47, 0x80, 0x00, bytes([0xB6, 0x00])))[-2:],
            b"\x69\x82",
        )

    def test_generate_returns_a_real_public_key_per_slot(self):
        """Task 09: GENERATE mints a real curve25519 keypair -- Ed25519 for
        sig/aut, X25519 for dec -- not the old `7F 49 00` placeholder."""
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))

        sig = applet.handle(_c(0x00, 0x47, 0x80, 0x00, bytes([0xB6, 0x00])))
        self.assertEqual(sig[-2:], SW_OK)
        self.assertEqual(sig[:2], bytes([0x7F, 0x49]))
        self.assertEqual(len(applet.private_keys["sig"].private_bytes_raw()), 32)

        dec = applet.handle(_c(0x00, 0x47, 0x80, 0x00, bytes([0xB8, 0x00])))
        self.assertEqual(dec[-2:], SW_OK)
        self.assertNotEqual(
            applet.private_keys["sig"].private_bytes_raw(),
            applet.private_keys["dec"].private_bytes_raw(),
        )

    def test_put_data_selects_the_algorithm_generate_then_honours(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        eddsa = bytes([0x16]) + bytes.fromhex("2B06010401DA470F01")

        self.assertEqual(applet.handle(_c(0x00, 0xDA, 0x00, 0xC1, eddsa)), SW_OK)
        self.assertEqual(applet.handle(_c(0x00, 0xCA, 0x00, 0xC1)), eddsa + SW_OK)

        self.assertEqual(
            applet.handle(_c(0x00, 0xDA, 0x00, 0xC1, b"\xde\xad\xbe\xef")),
            b"\x6a\x80",
            "only the two curve25519 shapes GENERATE can act on are accepted",
        )

    def test_put_data_requires_admin_pin(self):
        applet = OpenPGPApplet()
        eddsa = bytes([0x16]) + bytes.fromhex("2B06010401DA470F01")
        self.assertEqual(applet.handle(_c(0x00, 0xDA, 0x00, 0xC1, eddsa)), b"\x69\x82")

    def test_put_data_accepts_fingerprint_and_generation_time(self):
        """`generate_key`'s metadata PUT DATAs (20-byte fingerprint, 4-byte generation
        time) succeed, while invalid lengths are rejected."""
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        for tag in (0xC7, 0xC8, 0xC9):
            self.assertEqual(applet.handle(_c(0x00, 0xDA, 0x00, tag, bytes(20))), SW_OK)
            self.assertEqual(
                applet.handle(_c(0x00, 0xDA, 0x00, tag, b"\xaa")),
                SW_INCORRECT_PARAMETERS,
            )
        for tag in (0xCE, 0xCF, 0xD0):
            self.assertEqual(applet.handle(_c(0x00, 0xDA, 0x00, tag, bytes(4))), SW_OK)
            self.assertEqual(
                applet.handle(_c(0x00, 0xDA, 0x00, tag, b"\xaa")),
                SW_INCORRECT_PARAMETERS,
            )

    def test_put_data_fingerprint_and_generation_time_are_read_back(self):
        """Not merely accepted -- task 10's own gap: `oct status`/`oct sign` GET DATA
        them back composed into 'C5'/'CD' (all three fingerprints/generation-times
        concatenated) nested under Application Related Data, and fail outright
        ("Failed to get fingerprints") without a real readback. Confirmed against a
        real `oct status`/`oct sign` run through `hardware-double-harness`, not merely
        unit-tested here."""
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        sig_fp = bytes(range(20))
        dec_fp = bytes(range(20, 40))
        applet.handle(_c(0x00, 0xDA, 0x00, 0xC7, sig_fp))
        applet.handle(_c(0x00, 0xDA, 0x00, 0xC8, dec_fp))
        sig_time = bytes.fromhex("6A96E364")
        applet.handle(_c(0x00, 0xDA, 0x00, 0xCE, sig_time))

        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0x6E))
        self.assertEqual(resp[-2:], SW_OK)
        [(_, outer_value)] = decode_tlv(resp[:-2])
        [(_, discretionary)] = [
            (tag, value) for tag, value in decode_tlv(outer_value) if tag == 0x73
        ]
        [(_, fingerprints)] = [
            (tag, value) for tag, value in decode_tlv(discretionary) if tag == 0xC5
        ]
        [(_, generation_times)] = [
            (tag, value) for tag, value in decode_tlv(discretionary) if tag == 0xCD
        ]
        self.assertEqual(fingerprints, sig_fp + dec_fp + bytes(20))
        self.assertEqual(generation_times, sig_time + bytes(4) + bytes(4))

    def test_native_parser_reads_unset_ca_fingerprints(self):
        applet = OpenPGPApplet()
        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0x6E))
        self.assertEqual(resp[-2:], SW_OK)
        data = ApplicationRelatedData.parse(resp[:-2])
        self.assertEqual(
            list(data.discretionary.ca_fingerprints.values()), [bytes(20)] * 3
        )


class OpenPGPTouchPolicy(unittest.TestCase):
    """Task 15: 'D6'/'D7'/'D8' (User Interaction Flag) are always present in Application
    Related Data -- `openpgp-card-0.7.0`'s `Card::set_touch_policy` refuses outright with
    `UnsupportedFeature("User Interaction Flag not available")` whenever a read of the
    slot's own UIF tag comes back absent, confirmed by tracing a real `oct admin touch`
    against an unpatched build of this responder (module docstring's own PUT DATA/GET
    DATA bullets)."""

    def test_default_touch_policy_is_present_for_every_slot(self):
        applet = OpenPGPApplet()
        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0x6E))
        self.assertEqual(resp[-2:], SW_OK)
        [(_, outer_value)] = decode_tlv(resp[:-2])
        [(_, discretionary)] = [
            (tag, value) for tag, value in decode_tlv(outer_value) if tag == 0x73
        ]
        present = dict(decode_tlv(discretionary))
        for tag in (0xD6, 0xD7, 0xD8):
            self.assertEqual(present[tag], bytes([0x00, 0x00]))

    def test_put_data_sets_the_touch_policy_and_it_reads_back(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        fixed = bytes([0x02, 0x00])  # TouchPolicy::Fixed, ocard/data.rs's own encoding
        self.assertEqual(applet.handle(_c(0x00, 0xDA, 0x00, 0xD6, fixed)), SW_OK)

        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0x6E))
        [(_, outer_value)] = decode_tlv(resp[:-2])
        [(_, discretionary)] = [
            (tag, value) for tag, value in decode_tlv(outer_value) if tag == 0x73
        ]
        present = dict(decode_tlv(discretionary))
        self.assertEqual(present[0xD6], fixed)
        # Untouched slots stay at the default -- `oct admin touch` scopes to one slot
        # at a time, never all three.
        self.assertEqual(present[0xD7], bytes([0x00, 0x00]))

    def test_put_data_requires_admin_pin(self):
        applet = OpenPGPApplet()
        self.assertEqual(
            applet.handle(_c(0x00, 0xDA, 0x00, 0xD6, bytes([0x01, 0x00]))),
            b"\x69\x82",
        )

    def test_put_data_refuses_a_value_of_the_wrong_length(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        self.assertEqual(
            applet.handle(_c(0x00, 0xDA, 0x00, 0xD6, bytes([0x01]))),
            b"\x6a\x80",
        )

    def test_factory_reset_restores_the_default_touch_policy(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        applet.handle(_c(0x00, 0xDA, 0x00, 0xD6, bytes([0x02, 0x00])))
        applet.reset()
        self.assertEqual(applet.touch_policies["sig"], bytes([0x00, 0x00]))

    def test_fixed_policies_cannot_be_relaxed_without_reset(self):
        for fixed in (b"\x02\x20", b"\x04\x20"):
            with self.subTest(policy=fixed):
                applet = OpenPGPApplet()
                applet.handle(_c(0, 0x20, 0, 0x83, b"12345678"))
                self.assertEqual(applet.handle(_c(0, 0xDA, 0, 0xD6, fixed)), SW_OK)
                self.assertEqual(
                    applet.handle(_c(0, 0xDA, 0, 0xD6, b"\x00\x20")), b"\x69\x85"
                )
                self.assertEqual(applet.touch_policies["sig"], fixed)


def _key_import_body(crt_tag: int, scalar: bytes) -> bytes:
    """One Extended Header List DO ('4D'), section 4.4.3.12: a CRT tag selecting the
    slot, the Cardholder Private Key Template ('7F48', tag+length headers only, no
    value bytes), then the concatenated component data ('5F48') those headers describe
    -- here, just the private scalar under component tag '92'."""
    crt = bytes([crt_tag, 0x00])
    template = bytes([0x92, len(scalar)])
    concatenated = scalar
    inner = (
        crt
        + bytes([0x7F, 0x48, len(template)])
        + template
        + bytes([0x5F, 0x48, len(concatenated)])
        + concatenated
    )
    return bytes([0x4D, len(inner)]) + inner


class OpenPGPKeyImport(unittest.TestCase):
    """Task 10: PUT DATA (P1 '3F' P2 'FF') key import, `copy-to-card`'s own APDU."""

    def test_imports_a_signing_key_into_the_sig_slot(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        scalar = Ed25519PrivateKey.generate().private_bytes_raw()

        body = _key_import_body(0xB6, scalar)
        self.assertEqual(applet.handle(_c(0x00, 0xDB, 0x3F, 0xFF, body)), SW_OK)

        self.assertTrue(applet.subkeys["sig"])
        self.assertEqual(applet.private_keys["sig"].private_bytes_raw(), scalar)

    def test_imports_a_decryption_key_as_x25519_into_the_dec_slot(self):
        """The scalar this component carries on the wire is byte-reversed from the
        native little-endian form `X25519PrivateKey` expects -- `openpgp-card-rpgp`'s
        own `private.rs` uploads `secret.to_bytes_rev()` for this exact reason ("the sad
        reversed x25519 wire format in OpenPGP"), confirmed by reading that crate's
        source rather than assumed. A real `oct admin import` sends the reversed bytes;
        this test does the same, and asserts the applet un-reverses them back to the
        original native scalar rather than storing the wire bytes verbatim."""
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        scalar = X25519PrivateKey.generate().private_bytes_raw()

        body = _key_import_body(0xB8, scalar[::-1])
        self.assertEqual(applet.handle(_c(0x00, 0xDB, 0x3F, 0xFF, body)), SW_OK)

        self.assertTrue(applet.subkeys["dec"])
        self.assertEqual(applet.private_keys["dec"].private_bytes_raw(), scalar)
        self.assertIsInstance(applet.private_keys["dec"], X25519PrivateKey)

    def test_the_imported_key_actually_signs(self):
        """Structural APDU coverage alone would not be enough -- the imported key must
        actually work, the same standard task 09 held GENERATE to."""
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        private_key = Ed25519PrivateKey.generate()
        scalar = private_key.private_bytes_raw()

        applet.handle(_c(0x00, 0xDB, 0x3F, 0xFF, _key_import_body(0xB6, scalar)))
        applet.handle(_c(0x00, 0x20, 0x00, 0x81, b"123456"))

        message = b"proof this is the imported key, not a generated one"
        result = applet.handle(_c(0x00, 0x2A, 0x9E, 0x9A, message))
        self.assertEqual(result[-2:], SW_OK)
        private_key.public_key().verify(result[:-2], message)  # raises if invalid

    def test_refused_without_admin_pin(self):
        applet = OpenPGPApplet()
        scalar = Ed25519PrivateKey.generate().private_bytes_raw()
        self.assertEqual(
            applet.handle(_c(0x00, 0xDB, 0x3F, 0xFF, _key_import_body(0xB6, scalar))),
            b"\x69\x82",
        )

    def test_refuses_a_body_with_no_extended_header_list(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        self.assertEqual(
            applet.handle(_c(0x00, 0xDB, 0x3F, 0xFF, b"\xaa\x01\x00")), b"\x6a\x80"
        )

    def test_refuses_an_unrecognised_crt_tag(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        scalar = Ed25519PrivateKey.generate().private_bytes_raw()
        self.assertEqual(
            applet.handle(_c(0x00, 0xDB, 0x3F, 0xFF, _key_import_body(0x00, scalar))),
            b"\x6a\x80",
        )

    def test_ignores_a_public_key_component_rather_than_requiring_one(self):
        """`import_format` stays `None` here (no `algorithm_information_cached()`
        modelled) -- a '99' component, had one arrived, must not be required or make
        the import fail."""
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        scalar = Ed25519PrivateKey.generate().private_bytes_raw()
        public = bytes(range(32))

        crt = bytes([0xB6, 0x00])
        template = bytes([0x92, len(scalar), 0x99, len(public)])
        concatenated = scalar + public
        inner = (
            crt
            + bytes([0x7F, 0x48, len(template)])
            + template
            + bytes([0x5F, 0x48, len(concatenated)])
            + concatenated
        )
        body = bytes([0x4D, len(inner)]) + inner

        self.assertEqual(applet.handle(_c(0x00, 0xDB, 0x3F, 0xFF, body)), SW_OK)
        self.assertEqual(applet.private_keys["sig"].private_bytes_raw(), scalar)


class OpenPGPComputeDigitalSignature(unittest.TestCase):
    def test_signs_with_the_real_sig_key_and_verifies(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        applet.handle(_c(0x00, 0x47, 0x80, 0x00, bytes([0xB6, 0x00])))
        applet.handle(_c(0x00, 0x20, 0x00, 0x81, b"123456"))

        message = b"the certificate's to-be-signed data"
        result = applet.handle(_c(0x00, 0x2A, 0x9E, 0x9A, message))
        self.assertEqual(result[-2:], SW_OK)
        signature = result[:-2]

        public_key = applet.private_keys["sig"].public_key()
        public_key.verify(signature, message)  # raises if invalid

    def test_requires_user_pin(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        applet.handle(_c(0x00, 0x47, 0x80, 0x00, bytes([0xB6, 0x00])))
        self.assertEqual(
            applet.handle(_c(0x00, 0x2A, 0x9E, 0x9A, b"anything"))[-2:], b"\x69\x82"
        )

    def test_requires_a_generated_sig_key(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x81, b"123456"))
        self.assertEqual(
            applet.handle(_c(0x00, 0x2A, 0x9E, 0x9A, b"anything"))[-2:], b"\x69\x85"
        )


class OpenPGPDecipher(unittest.TestCase):
    """PSO: DECIPHER (INS '2A', P1 '80' P2 '86'), section 7.2.11 -- `oct decrypt --card`'s
    own APDU. Round-trips a real X25519 exchange through the same reversed-scalar import
    path `copy-to-card` uses (`OpenPGPKeyImport.
    test_imports_a_decryption_key_as_x25519_into_the_dec_slot`'s own reasoning applies
    here too), then confirms the shared secret the applet returns for a genuine ephemeral
    peer key matches what a plain `X25519PrivateKey.exchange()` computes independently --
    the double's own internal consistency, not a cross-tool (`sq`/`oct`) claim."""

    def _import_dec_key(self, applet: OpenPGPApplet) -> X25519PrivateKey:
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        private_key = X25519PrivateKey.generate()
        scalar = private_key.private_bytes_raw()
        body = _key_import_body(0xB8, scalar[::-1])
        self.assertEqual(applet.handle(_c(0x00, 0xDB, 0x3F, 0xFF, body)), SW_OK)
        return private_key

    def _cipher_do(self, peer_public_key: X25519PublicKey) -> bytes:
        # Curve25519Legacy's external public key wears a leading '40' prefix on the
        # wire (`openpgp-card-rpgp`'s own `private.rs` public-key encoding) which
        # `oct`'s client strips before sending (`cardslot.rs`'s own
        # `ECCCurve::Curve25519Legacy => &public_point[1..]`) -- so the applet receives
        # exactly the 32 raw bytes built here, no prefix.
        raw = peer_public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        return tlv(0xA6, tlv(0x7F49, tlv(0x86, raw)))

    def test_deciphers_a_real_x25519_exchange(self):
        applet = OpenPGPApplet()
        private_key = self._import_dec_key(applet)
        applet.handle(_c(0x00, 0x20, 0x00, 0x82, b"123456"))

        peer_private_key = X25519PrivateKey.generate()
        cipher = self._cipher_do(peer_private_key.public_key())

        result = applet.handle(_c(0x00, 0x2A, 0x80, 0x86, cipher))
        self.assertEqual(result[-2:], SW_OK)
        shared_secret = result[:-2]

        self.assertEqual(
            shared_secret, private_key.exchange(peer_private_key.public_key())
        )
        self.assertEqual(
            shared_secret, peer_private_key.exchange(private_key.public_key())
        )

    def test_requires_user_pin(self):
        applet = OpenPGPApplet()
        self._import_dec_key(applet)
        applet.handle(_c(0, 0x20, 0, 0x81, b"123456"))  # signing only
        cipher = self._cipher_do(X25519PrivateKey.generate().public_key())
        self.assertEqual(
            applet.handle(_c(0x00, 0x2A, 0x80, 0x86, cipher))[-2:], b"\x69\x82"
        )

    def test_requires_an_imported_dec_key(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x82, b"123456"))
        cipher = self._cipher_do(X25519PrivateKey.generate().public_key())
        self.assertEqual(
            applet.handle(_c(0x00, 0x2A, 0x80, 0x86, cipher))[-2:], b"\x69\x85"
        )


class OpenPGPGetData(unittest.TestCase):
    """06's vpcd client -- and every real client it fronts for `oct`/`ykman` -- reads
    Application Related Data (tag '00 6E') to identify the card before doing anything
    else; a card that can't answer GET DATA can't be discovered at all."""

    def test_application_related_data_contains_a_well_formed_aid(self):
        # Uses `decode_tlv` rather than hand-parsing a single length byte -- the
        # constructed DO's own body now exceeds 127 bytes (the composite 'C5'/'CD'
        # fingerprint/generation-time DOs this task added), so its own BER length is
        # long-form ('81' + one length byte), not the short-form single byte a
        # hand-rolled parse here used to assume.
        applet = OpenPGPApplet()
        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0x6E))
        self.assertEqual(resp[-2:], SW_OK)
        body = resp[:-2]
        [(outer_tag, outer_value)] = decode_tlv(body)
        self.assertEqual(outer_tag, 0x6E)
        [(aid_tag, aid)] = [
            (tag, value) for tag, value in decode_tlv(outer_value) if tag == 0x4F
        ]
        self.assertEqual(aid_tag, 0x4F)
        self.assertEqual(len(aid), 16)
        self.assertEqual(aid[:6], bytes.fromhex("D27600012401"))

    def test_application_identifier_readable_directly(self):
        applet = OpenPGPApplet()
        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0x4F))
        self.assertEqual(resp[-2:], SW_OK)
        self.assertEqual(len(resp[:-2]), 16)
        self.assertEqual(resp[:6], bytes.fromhex("D27600012401"))

    def test_application_related_data_carries_historical_bytes(self):
        # `openpgp-card` reads Historical Bytes ('5F52') back out of Application Related
        # Data itself, not the ATR -- found empirically, see openpgp.py's own comment.
        applet = OpenPGPApplet()
        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0x6E))
        body = resp[:-2]
        self.assertIn(bytes([0x5F, 0x52]), body)

    def test_pw_status_bytes_reflect_live_retry_counters(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"wrong"))
        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0xC4))
        self.assertEqual(resp[-2:], SW_OK)
        # Byte 7 (index 6) of PW Status Bytes is PW3's current retry counter.
        self.assertEqual(resp[6], 2)

    def test_cardholder_related_data_answers_ok_before_application_related_data(self):
        # Task 10's own gap: `oct status`/`oct sign` both read this DO ('00 65') ahead
        # of Application Related Data, unconditionally, and fail outright without it --
        # confirmed against a real `oct status` run through `hardware-double-harness`.
        applet = OpenPGPApplet()
        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0x65))
        self.assertEqual(resp[-2:], SW_OK)
        [(tag, value)] = decode_tlv(resp[:-2])
        self.assertEqual(tag, 0x65)
        self.assertEqual(value, b"")

    def test_cardholder_name_and_language_answer_ok_but_empty(self):
        # `scdaemon` reads all three Cardholder Related Data members directly, right
        # after the '00 65' template, and abandons the card on the first refusal -- so
        # an unpersonalised card has to answer these, not merely carry the template.
        applet = OpenPGPApplet()
        for tag in (0x5B, 0x5F2D):
            resp = applet.handle(_c(0x00, 0xCA, tag >> 8, tag & 0xFF))
            self.assertEqual(resp, SW_OK)

    def test_sex_answers_the_iso_5218_not_applicable_digit(self):
        applet = OpenPGPApplet()
        resp = applet.handle(_c(0x00, 0xCA, 0x5F, 0x35))
        self.assertEqual(resp[-2:], SW_OK)
        self.assertEqual(resp[:-2], b"9")

    def test_login_data_and_url_answer_ok_but_empty(self):
        applet = OpenPGPApplet()
        for tag in (0x5E, 0x5F50):
            resp = applet.handle(_c(0x00, 0xCA, tag >> 8, tag & 0xFF))
            self.assertEqual(resp, SW_OK)

    def test_security_support_template_carries_a_zero_signature_counter(self):
        # `oct status` reads this ('00 7A') unconditionally too, to report "Signatures
        # made"; no counter is tracked in this double's scope, so it stays zero.
        applet = OpenPGPApplet()
        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0x7A))
        self.assertEqual(resp[-2:], SW_OK)
        [(outer_tag, outer_value)] = decode_tlv(resp[:-2])
        self.assertEqual(outer_tag, 0x7A)
        [(counter_tag, counter)] = decode_tlv(outer_value)
        self.assertEqual(counter_tag, 0x93)
        self.assertEqual(counter, bytes(3))


class OpenPGPReadPublicKey(unittest.TestCase):
    """GENERATE ASYMMETRIC KEY PAIR's P1 '81' ("read public key") path -- `oct sign`/
    `oct decrypt` both call this ahead of PSO, unconditionally, to bind the operation to
    the right public key; found empirically (`IncorrectParametersCommandDataField`
    against an unpatched build of this responder, this task)."""

    def _generate(self, applet, crt_tag):
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        return applet.handle(_c(0x00, 0x47, 0x80, 0x00, bytes([crt_tag, 0x00])))

    def test_reads_back_the_same_public_key_generate_minted(self):
        applet = OpenPGPApplet()
        minted = self._generate(applet, 0xB6)
        self.assertEqual(minted[-2:], SW_OK)
        read_back = applet.handle(_c(0x00, 0x47, 0x81, 0x00, bytes([0xB6, 0x00])))
        self.assertEqual(read_back, minted)

    def test_no_admin_pin_required_to_read(self):
        applet = OpenPGPApplet()
        self._generate(applet, 0xB6)
        applet.handle(_c(0x00, 0x20, 0xFF, 0x83))  # drop PW3's verified status
        resp = applet.handle(_c(0x00, 0x47, 0x81, 0x00, bytes([0xB6, 0x00])))
        self.assertEqual(resp[-2:], SW_OK)

    def test_refuses_a_slot_with_no_key_on_it(self):
        applet = OpenPGPApplet()
        resp = applet.handle(_c(0x00, 0x47, 0x81, 0x00, bytes([0xB6, 0x00])))
        self.assertEqual(resp, SW_INCORRECT_PARAMETERS)


class PIVGetVersion(unittest.TestCase):
    """The PIV version enables the implemented native metadata interface."""

    def test_reports_the_version_implementing_key_metadata(self):
        applet = PIVApplet()
        resp = applet.handle(_c(0x00, 0xFD, 0x00, 0x00))
        self.assertEqual(resp[-2:], SW_OK)
        major, minor, patch = resp[0], resp[1], resp[2]
        self.assertGreaterEqual((major, minor, patch), (5, 4, 2))


class PIVMetadata(unittest.TestCase):
    def test_empty_and_occupied_slots_are_distinct_without_a_certificate(self):
        applet = PIVApplet()
        self.assertEqual(applet.handle(_c(0, 0xF7, 0, 0x82)), b"\x6a\x88")
        key = ec.generate_private_key(ec.SECP256R1())
        applet.keys[0x82] = key
        applet.pin_policies[0x82] = 3
        applet.touch_policies[0x82] = 2
        answer = applet.handle(_c(0, 0xF7, 0, 0x82))
        self.assertEqual(answer[-2:], SW_OK)
        self.assertIn(tlv(0x02, b"\x03\x02"), answer[:-2])
        point = key.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )
        self.assertIn(tlv(0x04, tlv(0x86, point)), answer[:-2])
        self.assertFalse(applet.pin_verified)
        self.assertFalse(applet.management_key_authenticated)

    def test_pin_retry_metadata_changes_after_a_failed_attempt(self):
        applet = PIVApplet()
        applet.handle(_c(0, 0x20, 0, 0x80, b"wrongpin"))
        answer = applet.handle(_c(0, 0xF7, 0, 0x80))
        self.assertEqual(answer, tlv(0x05, b"\x01") + tlv(0x06, b"\x03\x02") + SW_OK)


class PIVVerify(unittest.TestCase):
    def test_correct_pin_verifies(self):
        applet = PIVApplet()
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff")), SW_OK
        )

    def test_retry_counter_decrements_then_blocks(self):
        applet = PIVApplet()
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"000000\xff\xff")), b"\x63\xc2"
        )
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"000000\xff\xff")), b"\x63\xc1"
        )
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"000000\xff\xff")), b"\x69\x83"
        )


class PIVChangeReferenceData(unittest.TestCase):
    def test_pin_change_then_new_pin_verifies(self):
        applet = PIVApplet()
        old = b"123456\xff\xff"
        new = b"654321\xff\xff"
        self.assertEqual(applet.handle(_c(0x00, 0x24, 0x00, 0x80, old + new)), SW_OK)
        self.assertEqual(applet.handle(_c(0x00, 0x20, 0x00, 0x80, new)), SW_OK)

    def test_puk_change(self):
        applet = PIVApplet()
        old = b"12345678"
        new = b"87654321"
        self.assertEqual(applet.handle(_c(0x00, 0x24, 0x00, 0x81, old + new)), SW_OK)
        self.assertTrue(applet.puk.check(new))


class PIVResetRetryCounter(unittest.TestCase):
    def test_puk_unblocks_pin_and_sets_a_new_one(self):
        applet = PIVApplet()
        for _ in range(3):
            applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"000000\xff\xff"))
        self.assertTrue(applet.pin.blocked())

        new_pin = b"111111\xff\xff"
        self.assertEqual(
            applet.handle(_c(0x00, 0x2C, 0x00, 0x80, b"12345678" + new_pin)),
            SW_OK,
        )
        self.assertFalse(applet.pin.blocked())
        self.assertEqual(applet.handle(_c(0x00, 0x20, 0x00, 0x80, new_pin)), SW_OK)


class PIVManagementKeyMutualAuthentication(unittest.TestCase):
    """SP 800-73-4 Part 2 Appendix A.2's own worked example, driven through the
    responder rather than asserted against directly, to prove the handshake -- not just
    that the responder returns success unconditionally, which would make the
    reset-destroys-key-material claim below untestable."""

    def _authenticate(self, applet: PIVApplet, key: bytes) -> bool:
        witness_response = applet.handle(
            _c(0x00, 0x87, 0x00, 0x9B, b"\x7c\x02\x80\x00")
        )
        self.assertEqual(witness_response[:4], b"\x7c\x0a\x80\x08")
        encrypted_witness = witness_response[4:12]
        witness = triple_des_ecb_decrypt(encrypted_witness, key)

        challenge = bytes(range(9, 17))
        body = b"\x7c\x16\x80\x08" + witness + b"\x81\x08" + challenge + b"\x82\x00"
        reply = applet.handle(_c(0x00, 0x87, 0x00, 0x9B, body))
        if reply[-2:] != SW_OK:
            return False
        encrypted_challenge = reply[4:12]
        return triple_des_ecb_decrypt(encrypted_challenge, key) == challenge

    def test_correct_management_key_authenticates(self):
        applet = PIVApplet()
        self.assertTrue(self._authenticate(applet, applet.management_key))
        self.assertTrue(applet.management_key_authenticated)

    def test_wrong_management_key_does_not_authenticate(self):
        applet = PIVApplet()
        wrong_key = bytes(range(24, 48))
        self.assertFalse(self._authenticate(applet, wrong_key))
        self.assertFalse(applet.management_key_authenticated)

    def test_truncated_challenge_is_rejected_without_authenticating(self):
        applet = PIVApplet()
        reply = applet.handle(_c(0x00, 0x87, 0x00, 0x9B, b"\x7c\x02\x80\x00"))
        witness = triple_des_ecb_decrypt(reply[4:12], applet.management_key)
        truncated = b"\x7c\x16\x80\x08" + witness + b"\x81\x08\x01"
        self.assertEqual(
            applet.handle(_c(0x00, 0x87, 0x00, 0x9B, truncated)), b"\x6a\x80"
        )
        self.assertFalse(applet.management_key_authenticated)
        self.assertTrue(self._authenticate(applet, applet.management_key))

    def test_change_management_key_is_effective(self):
        applet = PIVApplet()
        default_key = applet.management_key
        self.assertTrue(self._authenticate(applet, default_key))

        new_key = bytes(range(24))
        applet.management_key = new_key
        applet.management_key_authenticated = False

        self.assertFalse(self._authenticate(applet, default_key))
        self.assertTrue(self._authenticate(applet, new_key))


class PIVSetManagementKey(unittest.TestCase):
    """SET MANAGEMENT KEY (INS 'FF') -- the *write-a-new-management-key* half
    `age-plugin-yubikey --generate`'s own migration step needs, distinct from GENERAL
    AUTHENTICATE's '9B' *authenticate-with-the-current-one* handshake, which
    `PIVManagementKeyMutualAuthentication` above already exercises via direct field
    mutation rather than this instruction."""

    def _authenticate(self, applet: PIVApplet, key: bytes) -> bool:
        witness_response = applet.handle(
            _c(0x00, 0x87, 0x00, 0x9B, b"\x7c\x02\x80\x00")
        )
        encrypted_witness = witness_response[4:12]
        witness = triple_des_ecb_decrypt(encrypted_witness, key)
        challenge = bytes(range(9, 17))
        body = b"\x7c\x16\x80\x08" + witness + b"\x81\x08" + challenge + b"\x82\x00"
        reply = applet.handle(_c(0x00, 0x87, 0x00, 0x9B, body))
        return reply[-2:] == SW_OK

    def test_sets_a_new_management_key_that_then_authenticates(self):
        applet = PIVApplet()
        self.assertTrue(self._authenticate(applet, applet.management_key))

        new_key = bytes(range(24))
        body = b"\x03\x9b\x18" + new_key
        response = applet.handle(_c(0x00, 0xFF, 0xFF, 0xFF, body))
        self.assertEqual(response, SW_OK)
        self.assertEqual(applet.management_key, new_key)

        applet.management_key_authenticated = False
        self.assertFalse(self._authenticate(applet, bytes(range(24, 48))))
        self.assertTrue(self._authenticate(applet, new_key))

    def test_requires_prior_management_key_authentication(self):
        applet = PIVApplet()
        body = b"\x03\x9b\x18" + bytes(range(24))
        response = applet.handle(_c(0x00, 0xFF, 0xFF, 0xFF, body))
        self.assertEqual(response[-2:], b"\x69\x82")
        self.assertEqual(applet.management_key, PIVApplet().management_key)

    def test_rejects_a_key_of_the_wrong_length_for_its_type(self):
        applet = PIVApplet()
        self.assertTrue(self._authenticate(applet, applet.management_key))
        body = b"\x03\x9b\x10" + bytes(range(16))
        response = applet.handle(_c(0x00, 0xFF, 0xFF, 0xFF, body))
        self.assertEqual(response, SW_INCORRECT_PARAMETERS)

    def test_rejects_an_unrecognised_key_type(self):
        applet = PIVApplet()
        self.assertTrue(self._authenticate(applet, applet.management_key))
        body = b"\x09\x9b\x10" + bytes(range(16))
        response = applet.handle(_c(0x00, 0xFF, 0xFF, 0xFF, body))
        self.assertEqual(response, SW_INCORRECT_PARAMETERS)

    def test_rotates_to_each_aes_size_and_authenticates_with_aes(self):
        for algorithm, size in ((0x08, 16), (0x0A, 24), (0x0C, 32)):
            with self.subTest(algorithm=algorithm):
                applet = PIVApplet()
                self.assertTrue(self._authenticate(applet, applet.management_key))
                key = bytes(range(size))
                self.assertEqual(
                    applet.handle(
                        _c(0, 0xFF, 0xFF, 0xFF, bytes([algorithm, 0x9B, size]) + key)
                    ),
                    SW_OK,
                )
                applet.deselect()
                metadata = applet.handle(_c(0, 0xF7, 0, 0x9B))
                self.assertEqual(dict(decode_tlv(metadata[:-2]))[1], bytes([algorithm]))

                request = tlv(0x7C, tlv(0x80, b""))
                self.assertEqual(
                    applet.handle(_c(0, 0x87, 0x03, 0x9B, request)), b"\x6b\x00"
                )
                reply = applet.handle(_c(0, 0x87, algorithm, 0x9B, request))
                self.assertEqual(reply[-2:], SW_OK)
                cipher = Cipher(algorithms.AES(key), modes.ECB())
                witness = cipher.decryptor().update(reply[4:-2])
                challenge = bytes(range(16, 32))
                answer = tlv(0x7C, tlv(0x80, witness) + tlv(0x81, challenge))
                reply = applet.handle(_c(0, 0x87, algorithm, 0x9B, answer))
                self.assertEqual(
                    reply,
                    tlv(0x7C, tlv(0x82, cipher.encryptor().update(challenge))) + SW_OK,
                )
                self.assertTrue(applet.management_key_authenticated)

                applet.reset()
                self.assertTrue(self._authenticate(applet, applet.management_key))

    def test_accepts_the_touch_policy_p2(self):
        applet = PIVApplet()
        self.assertTrue(self._authenticate(applet, applet.management_key))
        new_key = bytes(range(24))
        body = b"\x03\x9b\x18" + new_key
        response = applet.handle(_c(0x00, 0xFF, 0xFF, 0xFE, body))
        self.assertEqual(response, SW_OK)
        self.assertEqual(applet.management_key, new_key)


class PIVKeyGeneration(unittest.TestCase):
    def test_leaves_the_applet_holding_a_key(self):
        applet = PIVApplet()
        encrypted_witness = applet.handle(
            _c(0x00, 0x87, 0x00, 0x9B, b"\x7c\x02\x80\x00")
        )[4:12]
        witness = triple_des_ecb_decrypt(encrypted_witness, applet.management_key)
        challenge = bytes(range(1, 9))
        body = b"\x7c\x16\x80\x08" + witness + b"\x81\x08" + challenge + b"\x82\x00"
        applet.handle(_c(0x00, 0x87, 0x00, 0x9B, body))
        self.assertTrue(applet.management_key_authenticated)

        response = applet.handle(_c(0x00, 0x47, 0x00, 0x9A, b"\xac\x03\x80\x01\x11"))
        self.assertEqual(response[-2:], SW_OK)
        self.assertEqual(applet.keys.keys(), {0x9A})
        self.assertIsInstance(applet.keys[0x9A], ec.EllipticCurvePrivateKey)

    def test_holds_the_cached_touch_policy(self):
        applet = PIVApplet()
        encrypted_witness = applet.handle(
            _c(0x00, 0x87, 0x00, 0x9B, b"\x7c\x02\x80\x00")
        )[4:12]
        witness = triple_des_ecb_decrypt(encrypted_witness, applet.management_key)
        challenge = bytes(range(1, 9))
        body = b"\x7c\x16\x80\x08" + witness + b"\x81\x08" + challenge + b"\x82\x00"
        applet.handle(_c(0x00, 0x87, 0x00, 0x9B, body))
        self.assertTrue(applet.management_key_authenticated)
        response = applet.handle(
            _c(0x00, 0x47, 0x00, 0x82, b"\xac\x09\x80\x01\x11\xaa\x01\x02\xab\x01\x03")
        )
        self.assertEqual(response[-2:], SW_OK)
        self.assertEqual(applet.touch_policies[0x82], 0x03)

    def test_generates_and_signs_on_a_retired_slot(self):
        """`age-plugin-yubikey` discovers identities by scanning PIV's twenty retired
        slots ('82'-'95'), not the four standard ones -- confirmed against
        `yubikit.piv.SLOT`'s own `RETIRED1`..`RETIRED20`, driving GENERATE against one
        empirically found ambiguous when this responder only recognised the four
        standard `yubikit`-named key references."""
        applet = PIVApplet()
        encrypted_witness = applet.handle(
            _c(0x00, 0x87, 0x00, 0x9B, b"\x7c\x02\x80\x00")
        )[4:12]
        witness = triple_des_ecb_decrypt(encrypted_witness, applet.management_key)
        challenge = bytes(range(1, 9))
        body = b"\x7c\x16\x80\x08" + witness + b"\x81\x08" + challenge + b"\x82\x00"
        applet.handle(_c(0x00, 0x87, 0x00, 0x9B, body))

        response = applet.handle(_c(0x00, 0x47, 0x00, 0x82, b"\xac\x03\x80\x01\x11"))
        self.assertEqual(response[-2:], SW_OK)
        self.assertEqual(applet.keys.keys(), {0x82})

        applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff"))
        digest = bytes(range(32))
        sign_body = b"\x7c\x24\x82\x00\x81\x20" + digest
        signed = applet.handle(_c(0x00, 0x87, 0x11, 0x82, sign_body))
        self.assertEqual(signed[-2:], SW_OK)

        public_key = applet.keys[0x82].public_key()
        [(_, outer_value)] = decode_tlv(signed[:-2])
        [(_, signature)] = decode_tlv(outer_value)
        public_key.verify(signature, digest, ec.ECDSA(utils.Prehashed(SHA256())))


class PIVSignPinPolicy(unittest.TestCase):
    """The blocker the previous refresh filed: `_sign` did not check `pin_verified` at
    all, so a PIN-caching test against the double would pass trivially -- a false green,
    not a confirmation. These exercise the PIN policy GENERATE stores per key reference
    (`_TAG_PIN_POLICY`) and the sign-time gate/cache-scope it now drives."""

    def _authenticate_management_key(self, applet):
        encrypted_witness = applet.handle(
            _c(0x00, 0x87, 0x00, 0x9B, b"\x7c\x02\x80\x00")
        )[4:12]
        witness = triple_des_ecb_decrypt(encrypted_witness, applet.management_key)
        challenge = bytes(range(1, 9))
        body = b"\x7c\x16\x80\x08" + witness + b"\x81\x08" + challenge + b"\x82\x00"
        applet.handle(_c(0x00, 0x87, 0x00, 0x9B, body))

    def _generate(self, applet, slot, pin_policy=None):
        self._authenticate_management_key(applet)
        data = b"\xac\x03\x80\x01\x11"
        if pin_policy is not None:
            data = b"\xac\x06\x80\x01\x11\xaa\x01" + bytes([pin_policy])
        response = applet.handle(_c(0x00, 0x47, 0x00, slot, data))
        self.assertEqual(response[-2:], SW_OK)

    def _sign(self, applet, slot):
        digest = bytes(range(32))
        sign_body = b"\x7c\x24\x82\x00\x81\x20" + digest
        return applet.handle(_c(0x00, 0x87, 0x11, slot, sign_body))

    def test_default_policy_refuses_sign_without_a_prior_verify(self):
        applet = PIVApplet()
        self._generate(applet, 0x82)
        self.assertEqual(self._sign(applet, 0x82)[-2:], b"\x69\x82")

    def test_default_policy_signs_once_pin_is_verified(self):
        applet = PIVApplet()
        self._generate(applet, 0x82)
        applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff"))
        self.assertEqual(self._sign(applet, 0x82)[-2:], SW_OK)

    def test_default_card_authentication_slot_does_not_require_pin(self):
        applet = PIVApplet()
        self._generate(applet, 0x9E)
        self.assertEqual(self._sign(applet, 0x9E)[-2:], SW_OK)

    def test_default_signing_slot_requires_fresh_pin_for_every_signature(self):
        applet = PIVApplet()
        self._generate(applet, 0x9C)
        applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff"))
        self.assertEqual(self._sign(applet, 0x9C)[-2:], SW_OK)
        self.assertEqual(self._sign(applet, 0x9C)[-2:], b"\x69\x82")

    def test_once_policy_cache_survives_a_second_sign(self):
        applet = PIVApplet()
        self._generate(applet, 0x82, pin_policy=0x02)  # ONCE
        applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff"))
        self.assertEqual(self._sign(applet, 0x82)[-2:], SW_OK)
        self.assertEqual(self._sign(applet, 0x82)[-2:], SW_OK)

    def test_always_policy_needs_a_fresh_verify_per_sign(self):
        applet = PIVApplet()
        self._generate(applet, 0x82, pin_policy=0x03)  # ALWAYS
        applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff"))
        self.assertEqual(self._sign(applet, 0x82)[-2:], SW_OK)
        self.assertEqual(self._sign(applet, 0x82)[-2:], b"\x69\x82")
        applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff"))
        self.assertEqual(self._sign(applet, 0x82)[-2:], SW_OK)

    def test_never_policy_signs_with_no_verify_at_all(self):
        applet = PIVApplet()
        self._generate(applet, 0x82, pin_policy=0x01)  # NEVER
        self.assertEqual(self._sign(applet, 0x82)[-2:], SW_OK)

    def test_iris_object_requires_session_pin_and_survives_pin_always_key_op(self):
        applet = PIVApplet()
        self._generate(applet, 0x82, pin_policy=0x03)  # ALWAYS
        iris_put = _c(
            0x00,
            0xDB,
            0x3F,
            0xFF,
            tlv(0x5C, bytes.fromhex("5FC121")) + tlv(0x53, b"\xe1\x02\xc1\x00"),
        )
        iris_get = _c(0x00, 0xCB, 0x3F, 0xFF, tlv(0x5C, bytes.fromhex("5FC121")))
        self.assertEqual(applet.handle(iris_put), SW_OK)

        # Unauthenticated GET DATA on Iris must be refused.
        self.assertEqual(applet.handle(iris_get), b"\x69\x82")

        # VERIFY -> PIN-always sign -> GET DATA Iris must succeed, while a second
        # PIN-always sign without a fresh VERIFY must still fail.
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff")), SW_OK
        )
        self.assertEqual(self._sign(applet, 0x82)[-2:], SW_OK)
        self.assertEqual(applet.handle(iris_get)[-2:], SW_OK)
        self.assertEqual(self._sign(applet, 0x82)[-2:], b"\x69\x82")

        # Reading Iris before a PIN-always op consumes single-use PIN freshness.
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff")), SW_OK
        )
        self.assertEqual(applet.handle(iris_get)[-2:], SW_OK)
        self.assertEqual(self._sign(applet, 0x82)[-2:], b"\x69\x82")


class PIVImport(unittest.TestCase):
    def _import(self, applet, key, data=None):
        scalar = key.private_numbers().private_value.to_bytes(32, "big")
        body = data if data is not None else tlv(0x06, scalar) + tlv(0xAA, b"\x02")
        return applet.handle(_c(0x00, 0xFE, 0x11, 0x9C, body))

    def test_import_requires_management_authentication(self):
        applet = PIVApplet()
        key = ec.generate_private_key(ec.SECP256R1())

        self.assertEqual(self._import(applet, key), b"\x69\x82")
        self.assertEqual(applet.keys, {})

    def test_imported_key_signs_but_cannot_be_attested(self):
        applet = PIVApplet()
        applet.management_key_authenticated = True
        key = ec.generate_private_key(ec.SECP256R1())
        self.assertEqual(self._import(applet, key), SW_OK)
        self.assertEqual(
            applet.handle(_c(0x00, 0xF9, 0x9C, 0x00)), SW_INCORRECT_PARAMETERS
        )

        digest = bytes(range(32))
        body = b"\x7c\x24\x82\x00\x81\x20" + digest
        self.assertEqual(applet.handle(_c(0x00, 0x87, 0x11, 0x9C, body)), b"\x69\x82")
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff")), SW_OK
        )
        signed = applet.handle(_c(0x00, 0x87, 0x11, 0x9C, body))
        self.assertEqual(signed[-2:], SW_OK)
        [(_, outer)] = decode_tlv(signed[:-2])
        [(_, signature)] = decode_tlv(outer)
        key.public_key().verify(signature, digest, ec.ECDSA(utils.Prehashed(SHA256())))

        applet.reset()
        self.assertEqual(applet.keys, {})
        self.assertEqual(applet.imported_slots, set())

    def test_invalid_import_does_not_replace_slot(self):
        applet = PIVApplet()
        applet.management_key_authenticated = True
        original = ec.generate_private_key(ec.SECP256R1())
        self.assertEqual(self._import(applet, original), SW_OK)
        replacement = ec.generate_private_key(ec.SECP256R1())

        self.assertEqual(
            self._import(applet, replacement, tlv(0x06, b"\x00" * 32)),
            SW_INCORRECT_PARAMETERS,
        )
        self.assertEqual(
            self._import(applet, replacement, tlv(0x06, b"\x01")),
            SW_INCORRECT_PARAMETERS,
        )
        self.assertEqual(
            applet.keys[0x9C].private_numbers(), original.private_numbers()
        )


class PIVKeyAgreement(unittest.TestCase):
    """`age`'s decrypt path against a PIV-landed `age-plugin-yubikey` identity: ECDH
    key agreement over GENERAL AUTHENTICATE's ECCP256 P1, distinguished from `_sign`'s
    shape only by the request's own inner tag ('85' not '81') -- confirmed empirically
    against real `age -d` while closing
    plan/07-hardware-simulation/13-the-piv-responder-implements-ecdh-key-agreement."""

    def _authenticate_management_key(self, applet):
        encrypted_witness = applet.handle(
            _c(0x00, 0x87, 0x00, 0x9B, b"\x7c\x02\x80\x00")
        )[4:12]
        witness = triple_des_ecb_decrypt(encrypted_witness, applet.management_key)
        challenge = bytes(range(1, 9))
        body = b"\x7c\x16\x80\x08" + witness + b"\x81\x08" + challenge + b"\x82\x00"
        applet.handle(_c(0x00, 0x87, 0x00, 0x9B, body))

    def _generate(self, applet, slot, pin_policy=None):
        self._authenticate_management_key(applet)
        data = b"\xac\x03\x80\x01\x11"
        if pin_policy is not None:
            data = b"\xac\x06\x80\x01\x11\xaa\x01" + bytes([pin_policy])
        response = applet.handle(_c(0x00, 0x47, 0x00, slot, data))
        self.assertEqual(response[-2:], SW_OK)

    def _agree(self, applet, slot, peer_public_key):
        point = peer_public_key.public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )
        body = (
            b"\x7c"
            + bytes([len(point) + 4])
            + b"\x82\x00\x85"
            + bytes([len(point)])
            + point
        )
        return applet.handle(_c(0x00, 0x87, 0x11, slot, body))

    def test_agrees_on_the_same_secret_ecdh_would_produce_either_way(self):
        applet = PIVApplet()
        self._generate(applet, 0x82)
        applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff"))

        peer_key = ec.generate_private_key(ec.SECP256R1())
        response = self._agree(applet, 0x82, peer_key.public_key())
        self.assertEqual(response[-2:], SW_OK)

        [(_, outer_value)] = decode_tlv(response[:-2])
        [(_, shared_secret)] = decode_tlv(outer_value)

        card_key = applet.keys[0x82]
        expected = peer_key.exchange(ec.ECDH(), card_key.public_key())
        # ECDH is symmetric: the card's own exchange (using its private key against the
        # peer's public key) must match the peer's (using its private key against the
        # card's public key) -- the actual key-agreement claim, not just a shape check.
        self.assertEqual(
            card_key.exchange(ec.ECDH(), peer_key.public_key()), shared_secret
        )
        self.assertEqual(expected, shared_secret)

    def test_refuses_without_pin_verification_under_the_default_policy(self):
        applet = PIVApplet()
        self._generate(applet, 0x82)
        peer_key = ec.generate_private_key(ec.SECP256R1())
        self.assertEqual(
            self._agree(applet, 0x82, peer_key.public_key())[-2:], b"\x69\x82"
        )

    def test_never_policy_agrees_with_no_verify_at_all(self):
        applet = PIVApplet()
        self._generate(applet, 0x82, pin_policy=0x01)  # NEVER
        peer_key = ec.generate_private_key(ec.SECP256R1())
        self.assertEqual(self._agree(applet, 0x82, peer_key.public_key())[-2:], SW_OK)


class PIVReset(unittest.TestCase):
    def test_reset_requires_pin_and_puk_both_blocked(self):
        applet = PIVApplet()
        self.assertEqual(applet.handle(_c(0x00, 0xFB, 0x00, 0x00)), b"\x69\x85")

    def test_reset_destroys_key_material(self):
        """The third claim tier one cannot make: a reset destroys key material."""
        applet = PIVApplet()
        # Generate a key, so there is key material to destroy.
        encrypted_witness = applet.handle(
            _c(0x00, 0x87, 0x00, 0x9B, b"\x7c\x02\x80\x00")
        )[4:12]
        witness = triple_des_ecb_decrypt(encrypted_witness, applet.management_key)
        challenge = bytes(range(1, 9))
        body = b"\x7c\x16\x80\x08" + witness + b"\x81\x08" + challenge + b"\x82\x00"
        applet.handle(_c(0x00, 0x87, 0x00, 0x9B, body))
        applet.handle(_c(0x00, 0x47, 0x00, 0x9A, b"\xac\x03\x80\x01\x11"))
        self.assertEqual(applet.keys.keys(), {0x9A})

        for _ in range(3):
            applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"000000\xff\xff"))
        for _ in range(3):
            applet.handle(_c(0x00, 0x2C, 0x00, 0x80, b"00000000" + b"111111\xff\xff"))
        self.assertTrue(applet.pin.blocked())
        self.assertTrue(applet.puk.blocked())

        self.assertEqual(applet.handle(_c(0x00, 0xFB, 0x00, 0x00)), SW_OK)

        self.assertEqual(applet.keys, {})
        self.assertTrue(applet.pin.check(b"123456\xff\xff"))
        self.assertTrue(applet.puk.check(b"12345678"))


class PIVGetData(unittest.TestCase):
    """`ykman`'s PIV session start reads a proprietary object (pivman's own bookkeeping
    data) before doing anything else; "file not found" is what its own error handling
    treats as "no data yet", not a failure worth surfacing."""

    def test_unmodelled_object_reports_file_not_found(self):
        applet = PIVApplet()
        resp = applet.handle(
            _c(0x00, 0xCB, 0x3F, 0xFF, bytes([0x5C, 0x03, 0x5F, 0xC1, 0x09]))
        )
        self.assertEqual(resp, b"\x6a\x82")

    def test_chuid_and_discovery_are_served_by_a_fresh_applet(self):
        # The two objects a client reads to decide a PIV applet is there at all. An
        # applet that only serves what PUT DATA wrote is indistinguishable from absent.
        applet = PIVApplet()
        chuid = applet.handle(
            _c(0x00, 0xCB, 0x3F, 0xFF, bytes([0x5C, 0x03, 0x5F, 0xC1, 0x02]))
        )
        self.assertEqual(chuid[-2:], SW_OK)
        self.assertEqual(chuid[0], 0x53)

        discovery = applet.handle(
            _c(0x00, 0xCB, 0x3F, 0xFF, bytes([0x5C, 0x03, 0x5F, 0xC1, 0x07]))
        )
        self.assertEqual(discovery[-2:], SW_OK)
        # Discovery is the one object answered bare, in its own '7E' template.
        [(tag, value)] = decode_tlv(discovery[:-2])
        self.assertEqual(tag, 0x7E)
        self.assertIn(bytes.fromhex("A000000308000010000100"), value)


class PIVSelect(unittest.TestCase):
    def test_select_answers_an_application_property_template(self):
        # SELECT's reply is how `scdaemon` recognises the applet; an empty body is
        # enough for a client that only SELECTs to switch applets, and not enough here.
        [(tag, value)] = decode_tlv(PIVApplet().select_response())
        self.assertEqual(tag, 0x61)
        members = dict(decode_tlv(value))
        self.assertEqual(members[0x4F], bytes.fromhex("000010000100"))
        self.assertEqual(
            dict(decode_tlv(members[0x79]))[0x4F], bytes.fromhex("A000000308")
        )


class Deselect(unittest.TestCase):
    """The vpcd `RESET` control opcode (a power cycle, not a factory reset) clears only
    session state: values, retry counters, and generated keys are non-volatile and
    survive a real card's power cycle, unlike `reset()` (TERMINATE DF/ACTIVATE FILE, or
    PIV's `INS 'FB'`), which wipes everything back to factory defaults."""

    def test_openpgp_deselect_clears_verification_but_not_state(self):
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x24, 0x00, 0x83, b"1234567899999999"))
        self.assertTrue(applet.pw3.verified)

        applet.deselect()

        self.assertFalse(applet.pw3.verified)
        self.assertEqual(applet.pw3.value, b"99999999")

    def test_piv_deselect_clears_verification_but_not_state(self):
        applet = PIVApplet()
        applet.handle(_c(0x00, 0x24, 0x00, 0x80, b"123456\xff\xff111111\xff\xff"))
        self.assertTrue(applet.pin_verified)

        applet.deselect()

        self.assertFalse(applet.pin_verified)
        self.assertTrue(applet.pin.check(b"111111\xff\xff"))


class PIVAttestation(unittest.TestCase):
    """The path `age-plugin-yubikey` reads a landed slot's PIN and touch policies
    through. It takes it for every certificate it did not write itself, which is every
    certificate cryptid lands -- so without ATTEST both policies come back as `None`,
    print as `Unknown`, and `plugin_age`'s landing refuses the apply as degraded."""

    def _generate(self, applet, slot, body=b"\xac\x03\x80\x01\x11"):
        encrypted_witness = applet.handle(
            _c(0x00, 0x87, 0x00, 0x9B, b"\x7c\x02\x80\x00")
        )[4:12]
        witness = triple_des_ecb_decrypt(encrypted_witness, applet.management_key)
        challenge = bytes(range(1, 9))
        authenticate = (
            b"\x7c\x16\x80\x08" + witness + b"\x81\x08" + challenge + b"\x82\x00"
        )
        applet.handle(_c(0x00, 0x87, 0x00, 0x9B, authenticate))
        self.assertEqual(applet.handle(_c(0x00, 0x47, 0x00, slot, body))[-2:], SW_OK)

    def _attest(self, applet, slot):
        attested = applet.handle(_c(0x00, 0xF9, slot, 0x00))
        self.assertEqual(attested[-2:], SW_OK)
        return x509.load_der_x509_certificate(attested[:-2])

    def _policies(self, certificate):
        extension = certificate.extensions.get_extension_for_oid(
            x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.8")
        )
        return extension.value.value

    def test_reports_the_policies_the_slot_was_generated_with(self):
        applet = PIVApplet()
        # `AA 01 02` (PIN once) and `AB 01 03` (touch cached), the pair
        # `ykman piv keys generate --pin-policy once --touch-policy cached` sends.
        self._generate(applet, 0x82, b"\xac\x09\x80\x01\x11\xaa\x01\x02\xab\x01\x03")
        certificate = self._attest(applet, 0x82)

        self.assertEqual(self._policies(certificate), b"\x02\x03")
        self.assertEqual(
            certificate.public_key().public_bytes(
                Encoding.X962, PublicFormat.UncompressedPoint
            ),
            applet.keys[0x82]
            .public_key()
            .public_bytes(Encoding.X962, PublicFormat.UncompressedPoint),
        )

    def test_reports_the_slot_defaults_when_generate_named_no_policy(self):
        """ "Default" is never itself an answer: a real applet resolves it to what the
        firmware programs for the slot, and reports that."""
        applet = PIVApplet()
        self._generate(applet, 0x82)

        self.assertEqual(self._policies(self._attest(applet, 0x82)), b"\x02\x01")

    def test_signs_under_a_key_that_survives_a_reset(self):
        """A real attestation key is installed at the factory and outlives `piv reset`,
        which is why attestation still answers on a freshly reset token."""
        applet = PIVApplet()
        self._generate(applet, 0x82)
        before = applet.attestation_key.public_key()

        applet.reset()
        self._generate(applet, 0x82)
        certificate = self._attest(applet, 0x82)

        before.verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
            ec.ECDSA(SHA256()),
        )

    def test_refuses_a_slot_holding_no_key(self):
        applet = PIVApplet()

        self.assertEqual(
            applet.handle(_c(0x00, 0xF9, 0x82, 0x00)), SW_INCORRECT_PARAMETERS
        )


class InitialRetryLimits(unittest.TestCase):
    def test_openpgp_requires_admin_and_preserves_limits_after_pin_change(self):
        applet = OpenPGPApplet()
        command = _c(0, 0xF2, 0, 0, bytes([10, 9, 8]))
        self.assertEqual(applet.handle(command), b"\x69\x82")
        self.assertEqual(applet.handle(_c(0, 0x20, 0, 0x83, b"12345678")), b"\x90\x00")
        self.assertEqual(applet.handle(command), b"\x90\x00")
        self.assertEqual(applet.pw1.retries_left, 10)
        self.assertEqual(applet.pw3.retries_left, 8)
        self.assertEqual(
            applet.handle(_c(0, 0x24, 0, 0x81, b"123456654321")), b"\x90\x00"
        )
        applet.handle(_c(0, 0x20, 0, 0x81, b"badpin"))
        self.assertEqual(applet.pw1.retries_left, 9)
        applet.handle(_c(0, 0x20, 0, 0x81, b"654321"))
        self.assertEqual(applet.pw1.retries_left, 10)
        applet.reset()
        self.assertEqual(applet.pw1.retry_limit, 3)

    def test_piv_requires_both_authenticators_and_restores_defaults(self):
        applet = PIVApplet()
        command = _c(0, 0xFA, 10, 9)
        self.assertEqual(applet.handle(command), b"\x69\x82")
        applet.management_key_authenticated = True
        self.assertEqual(applet.handle(command), b"\x69\x82")
        applet.pin_verified = True
        applet.pin.value = b"654321\xff\xff"
        self.assertEqual(applet.handle(command), b"\x90\x00")
        self.assertEqual(applet.pin.value, b"123456\xff\xff")
        self.assertEqual((applet.pin.retry_limit, applet.puk.retry_limit), (10, 9))
        applet.handle(_c(0, 0x20, 0, 0x80, b"wrong!\xff\xff"))
        self.assertEqual(applet.pin.retries_left, 9)
        applet.handle(_c(0, 0x20, 0, 0x80, b"123456\xff\xff"))
        self.assertEqual(applet.pin.retries_left, 10)
        applet.reset()
        self.assertEqual(applet.pin.retry_limit, 3)

    def test_piv_unblocking_preserves_configured_retry_limit(self):
        applet = PIVApplet()
        applet.management_key_authenticated = applet.pin_verified = True
        self.assertEqual(applet.handle(_c(0, 0xFA, 10, 9)), SW_OK)
        applet.pin.retries_left = 0

        self.assertEqual(
            applet.handle(_c(0, 0x2C, 0, 0x80, b"12345678654321\xff\xff")), SW_OK
        )
        self.assertEqual((applet.pin.retry_limit, applet.pin.retries_left), (10, 10))


class APDUHardening(unittest.TestCase):
    def test_sw_retries_remaining_clamps_to_nibble_range(self):
        self.assertEqual(sw_retries_remaining(20), (0x63, 0xCF))
        self.assertEqual(sw_retries_remaining(15), (0x63, 0xCF))
        self.assertEqual(sw_retries_remaining(-3), (0x63, 0xC0))

    def test_parse_rejects_six_byte_lc_zero(self):
        with self.assertRaises(ValueError):
            CommandAPDU.parse(b"\x00\x20\x00\x80\x00\x00")

    def test_decode_tlv_rejects_three_byte_ber_tags(self):
        with self.assertRaises(ValueError):
            decode_tlv(b"\xdf\x81\x00\x01\xaa")


class CTAPHardening(unittest.TestCase):
    def _ctap(self, applet, cmd, payload):
        body = bytes([cmd]) + (
            payload if isinstance(payload, bytes) else cbor2.dumps(payload)
        )
        return applet.handle(_c(0x80, 0x10, 0x00, 0x00, body))

    def _pin_shared(self, applet):
        reply = self._ctap(applet, 0x06, {1: 1, 2: 2})
        auth_key = cbor2.loads(reply[1:-2])[1]
        client_priv = generate_private_key(SECP256R1())
        client_pub = client_priv.public_key().public_numbers()
        peer = EllipticCurvePublicKey.from_encoded_point(
            SECP256R1(), b"\x04" + auth_key[-2] + auth_key[-3]
        )
        shared = sha256(client_priv.exchange(ECDH(), peer)).digest()
        cose = {
            1: 2,
            3: -25,
            -1: 1,
            -2: client_pub.x.to_bytes(32, "big"),
            -3: client_pub.y.to_bytes(32, "big"),
        }
        return shared, cose, auth_key

    def _pin_token(self, applet, pin=b"123456"):
        shared, cose, _ = self._pin_shared(applet)
        enc = Cipher(algorithms.AES(shared), modes.CBC(b"\x00" * 16)).encryptor()
        pin_hash_enc = enc.update(sha256(pin).digest()[:16])
        reply = self._ctap(applet, 0x06, {1: 1, 2: 5, 3: cose, 6: pin_hash_enc})
        self.assertEqual(reply[0], 0x00)
        dec = Cipher(algorithms.AES(shared), modes.CBC(b"\x00" * 16)).decryptor()
        return dec.update(cbor2.loads(reply[1:-2])[2])

    def test_malformed_cbor_types_return_ctap_errors_without_crashing(self):
        applet = CTAPApplet()
        for cmd in (0x01, 0x02, 0x06, 0x0A):
            self.assertEqual(self._ctap(applet, cmd, [1, 2, 3]), b"\x12\x90\x00")
            self.assertEqual(self._ctap(applet, cmd, 42), b"\x12\x90\x00")

        # Non-dict rp/user and non-list algorithms in MakeCredential.
        self.assertEqual(
            self._ctap(
                applet,
                0x01,
                {1: b"\x01" * 32, 2: ["ssh:"], 3: {"id": b"a"}, 4: [{"alg": -8}]},
            ),
            b"\x12\x90\x00",
        )
        self.assertEqual(
            self._ctap(
                applet,
                0x01,
                {1: b"\x01" * 32, 2: {"id": "ssh:"}, 3: {"id": b"a"}, 4: 123},
            ),
            b"\x02\x90\x00",
        )
        # Short list peer key in ClientPIN.
        self.assertEqual(
            self._ctap(applet, 0x06, {1: 1, 2: 5, 3: [], 6: b"\x00" * 16}),
            b"\x02\x90\x00",
        )
        # Non-dict parameters in CredentialManagement subcommand 4.
        token = self._pin_token(applet)
        auth = hmac_digest(
            token, bytes([4]) + cbor2.dumps([1], canonical=True), "sha256"
        )[:16]
        self.assertEqual(
            self._ctap(applet, 0x0A, {1: 4, 2: [1], 3: 1, 4: auth}),
            b"\x02\x90\x00",
        )

    def test_credential_management_enumeration_mismatch_returns_no_credentials(self):
        applet = CTAPApplet()
        token = self._pin_token(applet)
        client_hash = b"\x01" * 32
        make_req = {
            1: client_hash,
            2: {"id": "ssh:one"},
            3: {"id": b"u1"},
            4: [{"alg": -8}],
            7: {"rk": True},
            8: hmac_digest(token, client_hash, "sha256")[:16],
            9: 1,
        }
        self.assertEqual(self._ctap(applet, 0x01, make_req)[0], 0x00)
        make_req2 = make_req | {2: {"id": "ssh:two"}}
        self.assertEqual(self._ctap(applet, 0x01, make_req2)[0], 0x00)

        # Start RP enumeration (subcommand 2), then call getNextCredential (5).
        rp_auth = hmac_digest(token, bytes([2]), "sha256")[:16]
        self.assertEqual(self._ctap(applet, 0x0A, {1: 2, 3: 1, 4: rp_auth})[0], 0x00)
        self.assertEqual(self._ctap(applet, 0x0A, {1: 5}), b"\x2e\x90\x00")

        # Start Credential enumeration (4), then call getNextRP (3).
        params = {1: sha256(b"ssh:one").digest()}
        cred_auth = hmac_digest(
            token, bytes([4]) + cbor2.dumps(params, canonical=True), "sha256"
        )[:16]
        self.assertEqual(
            self._ctap(applet, 0x0A, {1: 4, 2: params, 3: 1, 4: cred_auth})[0], 0x00
        )
        self.assertEqual(self._ctap(applet, 0x0A, {1: 3}), b"\x2e\x90\x00")

    def test_make_credential_requires_pin_when_set_and_allows_without_pin_when_unset(
        self,
    ):
        req = {
            1: b"\x01" * 32,
            2: {"id": "ssh:"},
            3: {"id": b"alice"},
            4: [{"alg": -8}],
        }
        self.assertEqual(self._ctap(CTAPApplet(), 0x01, req), b"\x36\x90\x00")
        self.assertEqual(self._ctap(CTAPApplet(pin=None), 0x01, req)[0], 0x00)

    def test_change_pin_checks_old_pin_and_rotates_key_agreement(self):
        applet = CTAPApplet()
        shared, cose, auth_key1 = self._pin_shared(applet)

        # Invalid pinHashEnc length (!= 16) returns INVALID_PARAMETER without burning retries.
        enc = Cipher(algorithms.AES(shared), modes.CBC(b"\x00" * 16)).encryptor()
        new_pin_enc = enc.update(b"654321".ljust(64, b"\0"))
        bad_len_hash = b"\x00" * 32
        pin_auth = hmac_digest(shared, new_pin_enc + bad_len_hash, "sha256")[:16]
        self.assertEqual(
            self._ctap(
                applet,
                0x06,
                {1: 1, 2: 4, 3: cose, 4: pin_auth, 5: new_pin_enc, 6: bad_len_hash},
            ),
            b"\x02\x90\x00",
        )
        self.assertEqual(applet.retries, 8)

        # Wrong current PIN + too-short new PIN must report PIN_INVALID (0x31), not PIN_POLICY (0x37),
        # decrement retries, and rotate keyAgreement.
        enc = Cipher(algorithms.AES(shared), modes.CBC(b"\x00" * 16)).encryptor()
        short_new_enc = enc.update(b"ab".ljust(64, b"\0"))
        enc2 = Cipher(algorithms.AES(shared), modes.CBC(b"\x00" * 16)).encryptor()
        wrong_old_enc = enc2.update(sha256(b"wrongpin").digest()[:16])
        pin_auth = hmac_digest(shared, short_new_enc + wrong_old_enc, "sha256")[:16]
        self.assertEqual(
            self._ctap(
                applet,
                0x06,
                {1: 1, 2: 4, 3: cose, 4: pin_auth, 5: short_new_enc, 6: wrong_old_enc},
            ),
            b"\x31\x90\x00",
        )
        self.assertEqual(applet.retries, 7)
        _, _, auth_key2 = self._pin_shared(applet)
        self.assertNotEqual(auth_key1, auth_key2)

        # power_cycle and CTAP reset rotate keyAgreement.
        applet.power_cycle()
        _, _, auth_key3 = self._pin_shared(applet)
        self.assertNotEqual(auth_key2, auth_key3)
        self.assertEqual(
            applet.handle(_c(0x80, 0x10, 0x00, 0x00, b"\x07")), b"\x00\x90\x00"
        )
        _, _, auth_key4 = self._pin_shared(applet)
        self.assertNotEqual(auth_key3, auth_key4)

    def test_iso_errors_and_up_false_options(self):
        applet = CTAPApplet()
        self.assertEqual(
            applet.handle(_c(0x00, 0x10, 0x00, 0x00, b"\x04")), b"\x6d\x00"
        )
        self.assertEqual(
            applet.handle(_c(0x80, 0x10, 0x01, 0x00, b"\x04")), b"\x6b\x00"
        )

        token = self._pin_token(applet)
        client_hash = b"\x01" * 32
        pin_auth = hmac_digest(token, client_hash, "sha256")[:16]
        make_req = {
            1: client_hash,
            2: {"id": "ssh:up"},
            3: {"id": b"alice"},
            4: [{"alg": -8}],
            7: {"up": False},
            8: pin_auth,
            9: 1,
        }
        self.assertEqual(self._ctap(applet, 0x01, make_req), b"\x2c\x90\x00")

        make_ok = make_req | {7: {"rk": True}}
        reply = self._ctap(applet, 0x01, make_ok)
        self.assertEqual(reply[0], 0x00)

        applet.presence = Mock(
            side_effect=AssertionError("presence must not be called")
        )
        silent = self._ctap(
            applet,
            0x02,
            {1: "ssh:up", 2: client_hash, 5: {"up": False}},
        )
        self.assertEqual(silent[0], 0x00)
        assertion = cbor2.loads(silent[1:-2])
        self.assertEqual(assertion[2][32] & 0x01, 0x00)
        self.assertEqual(applet.sign_count, 0)


class PIVHardening(unittest.TestCase):
    def test_truncated_and_invalid_policy_tlvs_in_generate_return_6a80(self):
        applet = PIVApplet()
        applet.management_key_authenticated = True
        for bad in (
            b"\xac\x05\x80\x01\x11\xaa\x01",
            b"\xac\x05\x80\x01\x11\xab\x01",
            b"\xac\x06\x80\x01\x11\xaa\x01\x04",
            b"\xac\x06\x80\x01\x11\xab\x01\x04",
        ):
            with self.subTest(bad=bad.hex()):
                self.assertEqual(
                    applet.handle(_c(0x00, 0x47, 0x00, 0x9A, bad)),
                    SW_INCORRECT_PARAMETERS,
                )

    def test_verify_rejects_overlong_pin_and_supports_p1_ff_reset(self):
        applet = PIVApplet()
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"12345678GARBAGE")),
            SW_INCORRECT_PARAMETERS,
        )
        self.assertEqual(applet.pin.retries_left, 3)

        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0x00, 0x80, b"123456\xff\xff")), SW_OK
        )
        self.assertTrue(applet.pin_verified)
        self.assertEqual(
            applet.handle(_c(0x00, 0x20, 0xFF, 0x80, b"\x00")),
            SW_INCORRECT_PARAMETERS,
        )
        self.assertEqual(applet.handle(_c(0x00, 0x20, 0xFF, 0x80)), SW_OK)
        self.assertFalse(applet.pin_verified)

    def test_sign_key_agree_put_data_import_and_mgmt_touch_validation(self):
        applet = PIVApplet()
        applet.management_key_authenticated = True
        applet.pin_verified = True
        self.assertEqual(
            applet.handle(_c(0x00, 0x47, 0x00, 0x9A, b"\xac\x03\x80\x01\x11"))[-2:],
            SW_OK,
        )
        digest = b"\x11" * 32
        # Non-empty 82 and trailing unknown tag must fail.
        self.assertEqual(
            applet.handle(
                _c(
                    0x00,
                    0x87,
                    0x11,
                    0x9A,
                    tlv(0x7C, tlv(0x82, b"\x00") + tlv(0x81, digest)),
                )
            ),
            SW_INCORRECT_PARAMETERS,
        )
        self.assertEqual(
            applet.handle(
                _c(
                    0x00,
                    0x87,
                    0x11,
                    0x9A,
                    tlv(0x7C, tlv(0x82, b"") + tlv(0x81, digest)) + b"\x00",
                )
            ),
            SW_INCORRECT_PARAMETERS,
        )
        # Trailing bytes in PUT DATA rejected.
        self.assertEqual(
            applet.handle(
                _c(
                    0x00,
                    0xDB,
                    0x3F,
                    0xFF,
                    tlv(0x5C, b"\x5f\xc1\x09") + tlv(0x53, b"ok") + b"\xff",
                )
            ),
            SW_INCORRECT_PARAMETERS,
        )
        self.assertNotIn(b"\x5f\xc1\x09", applet.objects)

        # IMPORT KEY rejects out-of-range policy values.
        scalar = (
            ec.generate_private_key(ec.SECP256R1())
            .private_numbers()
            .private_value.to_bytes(32, "big")
        )
        self.assertEqual(
            applet.handle(
                _c(0x00, 0xFE, 0x11, 0x9C, tlv(0x06, scalar) + tlv(0xAA, b"\x04"))
            ),
            SW_INCORRECT_PARAMETERS,
        )

        # Management touch policies P2=FE (always) and P2=FD (cached) are recorded in metadata.
        new_key = bytes(range(24))
        for p2, expected_policy in ((0xFE, 0x02), (0xFD, 0x03)):
            self.assertEqual(
                applet.handle(_c(0x00, 0xFF, 0xFF, p2, b"\x03\x9b\x18" + new_key)),
                SW_OK,
            )
            meta = dict(decode_tlv(applet.handle(_c(0x00, 0xF7, 0x00, 0x9B))[:-2]))
            self.assertEqual(meta[0x02], bytes([0x00, expected_policy]))


class OpenPGPHardening(unittest.TestCase):
    def test_change_reference_data_has_no_length_oracle_and_uses_exact_bytes(self):
        applet = OpenPGPApplet()
        # Non-zero P1 is rejected.
        self.assertEqual(
            applet.handle(_c(0x00, 0x24, 0x01, 0x83, b"1234567887654321")),
            b"\x6b\x00",
        )
        # Set a 10-byte PW3, then send an 8-byte wrong attempt: must burn a retry (63 C2),
        # not leak old_len by returning 6A 80.
        self.assertEqual(
            applet.handle(_c(0x00, 0x24, 0x00, 0x83, b"12345678" + b"0123456789")),
            SW_OK,
        )
        self.assertEqual(
            applet.handle(_c(0x00, 0x24, 0x00, 0x83, b"wrongpin")),
            b"\x63\xc2",
        )

        # Distinct invalid UTF-8 byte sequences are not aliased by lossy decoding.
        applet2 = OpenPGPApplet()
        self.assertEqual(
            applet2.handle(
                _c(0x00, 0x24, 0x00, 0x81, b"123456\x80\x80\x80\x80\x80\x80")
            ),
            SW_OK,
        )
        self.assertEqual(
            applet2.handle(_c(0x00, 0x20, 0x00, 0x81, b"\x81" * 6)),
            b"\x63\xc2",
        )
        self.assertEqual(
            applet2.handle(_c(0x00, 0x20, 0x00, 0x81, b"\x80" * 6)),
            SW_OK,
        )

    def test_status_words_do_validation_and_signature_counter(self):
        applet = OpenPGPApplet()
        self.assertEqual(applet.handle(_c(0x00, 0xCA, 0x99, 0x99)), b"\x6a\x82")
        self.assertEqual(
            applet.handle(_c(0x00, 0xDA, 0x99, 0x99, b"\x00")), b"\x6a\x82"
        )
        self.assertEqual(applet.handle(_c(0x00, 0x2A, 0x01, 0x02)), b"\x6b\x00")
        self.assertEqual(
            applet.handle(_c(0x00, 0xDA, 0x3F, 0xFF, b"\x00")), b"\x6b\x00"
        )
        self.assertEqual(
            applet.handle(_c(0x00, 0xDB, 0x00, 0xD6, b"\x00\x00")), b"\x6b\x00"
        )

        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        # Invalid UIF mode / feature byte rejected.
        self.assertEqual(
            applet.handle(_c(0x00, 0xDA, 0x00, 0xD6, b"\x09\x20")),
            SW_INCORRECT_PARAMETERS,
        )
        # Slot-mismatched algorithm attributes rejected.
        ecdh = bytes([0x12]) + bytes.fromhex("2B060104019755010501")
        eddsa = bytes([0x16]) + bytes.fromhex("2B06010401DA470F01")
        self.assertEqual(
            applet.handle(_c(0x00, 0xDA, 0x00, 0xC1, ecdh)),
            SW_INCORRECT_PARAMETERS,
        )
        self.assertEqual(
            applet.handle(_c(0x00, 0xDA, 0x00, 0xC2, eddsa)),
            SW_INCORRECT_PARAMETERS,
        )

        # Signature counter increments after PSO: COMPUTE DIGITAL SIGNATURE.
        applet.handle(_c(0x00, 0x47, 0x80, 0x00, b"\xb6\x00"))
        applet.handle(_c(0x00, 0x20, 0x00, 0x81, b"123456"))
        self.assertEqual(applet.handle(_c(0x00, 0x2A, 0x9E, 0x9A, b"msg"))[-2:], SW_OK)
        sst = applet.handle(_c(0x00, 0xCA, 0x00, 0x7A))
        [(_, outer)] = decode_tlv(sst[:-2])
        [(_, counter)] = decode_tlv(outer)
        self.assertEqual(counter, b"\x00\x00\x01")


if __name__ == "__main__":
    unittest.main()
