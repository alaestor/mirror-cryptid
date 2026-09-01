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
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "hardware-double"))

from responder import CommandAPDU, OpenPGPApplet, PIVApplet  # noqa: E402
from responder.des import (  # noqa: E402
    triple_des_ecb_decrypt,
    triple_des_ecb_encrypt,
)

SW_OK = b"\x90\x00"


def _c(cla, ins, p1, p2, data=b""):
    return CommandAPDU(cla, ins, p1, p2, data)


class TripleDES(unittest.TestCase):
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


class OpenPGPChangeReferenceData(unittest.TestCase):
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

    def test_put_data_accepts_and_discards_fingerprint_and_generation_time(self):
        """`generate_key`'s own metadata PUT DATAs (fingerprint, generation time) must
        succeed, unconditionally, or `oct admin generate` never gets past the first
        subkey -- see task 09's live-fire trace."""
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        for tag in (0xC7, 0xC8, 0xC9, 0xCE, 0xCF, 0xD0):
            self.assertEqual(applet.handle(_c(0x00, 0xDA, 0x00, tag, b"\xaa")), SW_OK)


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
        applet = OpenPGPApplet()
        applet.handle(_c(0x00, 0x20, 0x00, 0x83, b"12345678"))
        scalar = X25519PrivateKey.generate().private_bytes_raw()

        body = _key_import_body(0xB8, scalar)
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


class OpenPGPGetData(unittest.TestCase):
    """06's vpcd client -- and every real client it fronts for `oct`/`ykman` -- reads
    Application Related Data (tag '00 6E') to identify the card before doing anything
    else; a card that can't answer GET DATA can't be discovered at all."""

    def test_application_related_data_contains_a_well_formed_aid(self):
        applet = OpenPGPApplet()
        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0x6E))
        self.assertEqual(resp[-2:], SW_OK)
        body = resp[:-2]
        self.assertEqual(body[0], 0x6E)
        inner_len = body[1]
        self.assertEqual(len(body) - 2, inner_len)
        self.assertEqual(body[2], 0x4F)
        aid_len = body[3]
        aid = body[4 : 4 + aid_len]
        self.assertEqual(aid_len, 16)
        self.assertEqual(aid[:6], bytes.fromhex("D27600012401"))

    def test_application_identifier_readable_directly(self):
        applet = OpenPGPApplet()
        resp = applet.handle(_c(0x00, 0xCA, 0x00, 0x4F))
        self.assertEqual(resp[-2:], SW_OK)
        self.assertEqual(resp[0], 0x4F)
        self.assertEqual(resp[1], 16)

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


class PIVGetVersion(unittest.TestCase):
    """`ykman` (via yubikit's `PivSession`) sends this immediately after SELECT, before
    anything else -- see the module docstring on why the version reported is old."""

    def test_reports_a_version_below_every_proprietary_feature_gate(self):
        applet = PIVApplet()
        resp = applet.handle(_c(0x00, 0xFD, 0x00, 0x00))
        self.assertEqual(resp[-2:], SW_OK)
        major, minor, patch = resp[0], resp[1], resp[2]
        self.assertLess((major, minor, patch), (5, 3, 0))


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

    def test_change_management_key_is_effective(self):
        applet = PIVApplet()
        default_key = applet.management_key
        self.assertTrue(self._authenticate(applet, default_key))

        new_key = bytes(range(24))
        applet.management_key = new_key
        applet.management_key_authenticated = False

        self.assertFalse(self._authenticate(applet, default_key))
        self.assertTrue(self._authenticate(applet, new_key))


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
        self.assertEqual(applet.keys.keys(), {"auth"})
        self.assertIsInstance(applet.keys["auth"], ec.EllipticCurvePrivateKey)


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
        self.assertEqual(applet.keys.keys(), {"auth"})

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
        self.assertEqual(applet.pw3.value, "99999999")

    def test_piv_deselect_clears_verification_but_not_state(self):
        applet = PIVApplet()
        applet.handle(_c(0x00, 0x24, 0x00, 0x80, b"123456\xff\xff111111\xff\xff"))
        self.assertTrue(applet.pin_verified)

        applet.deselect()

        self.assertFalse(applet.pin_verified)
        self.assertTrue(applet.pin.check(b"111111\xff\xff"))


if __name__ == "__main__":
    unittest.main()
