"""Tests for pre-wait touch announcements, ordering, policy handling, and secret safety."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptid import generations, interaction
from cryptid.home import Home
from cryptid.plugin_age import group as age_group
from cryptid.plugin_age import landing as age_landing
from cryptid.plugin_age import roundtrip as age_roundtrip
from cryptid.plugin_age import terminal as age_terminal
from cryptid.plugin_age import verbs as age_verbs
from cryptid.plugin_pgp import landing_proof as pgp_proof
from cryptid.plugin_ssh import group as ssh_group
from cryptid.plugin_ssh import landing as ssh_landing
from cryptid.plugin_ssh import piv as ssh_piv


class _ProgressCapture:
    """Real pipe fd injected as `request["progress"]` so ordering and bytes are exact."""

    def __init__(self) -> None:
        self._r, self._w = os.pipe()
        self.events: list[tuple[str, str]] = []

    @property
    def fd(self) -> int:
        return self._w

    def drain(self) -> str:
        os.set_blocking(self._r, False)
        chunks = []
        while True:
            try:
                data = os.read(self._r, 65536)
            except BlockingIOError:
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode()

    def record(self, label: str) -> None:
        text = self.drain()
        if text:
            self.events.append(("notice", text))
        self.events.append(("call", label))

    def finish(self) -> list[tuple[str, str]]:
        text = self.drain()
        if text:
            self.events.append(("notice", text))
        return self.events

    def close(self) -> None:
        os.close(self._r)
        os.close(self._w)

    def __enter__(self) -> "_ProgressCapture":
        return self

    def __exit__(self, *_) -> None:
        self.close()


class TouchPolicyClassification(unittest.TestCase):
    def test_distinguishes_no_touch_required_cached_and_unknown_policies(self):
        self.assertIsNone(interaction.classify_policy("never"))
        self.assertIsNone(interaction.classify_policy("Off"))
        self.assertEqual(interaction.classify_policy("always"), "required")
        self.assertEqual(interaction.classify_policy("On"), "required")
        self.assertEqual(interaction.classify_policy("Fixed"), "required")
        self.assertEqual(interaction.classify_policy("cached"), "cached")
        self.assertEqual(interaction.classify_policy("Cached"), "cached")
        self.assertEqual(interaction.classify_policy("CachedFixed"), "cached")
        self.assertEqual(interaction.classify_policy(None), "possible")
        self.assertEqual(interaction.classify_policy("mystery"), "possible")

    def test_touch_notice_shows_context_and_suppresses_never(self):
        with _ProgressCapture() as cap:
            request = {"target": {"name": "alice/key/yk"}, "progress": cap.fd}
            self.assertFalse(
                interaction.touch(
                    request,
                    phase="PIV signing proof (slot 9c)",
                    serial="33205814",
                    applet="piv",
                    pin_domain="PIV PIN (supplied, not FIDO)",
                    policy="never",
                )
            )
            self.assertEqual(cap.drain(), "")

            self.assertTrue(
                interaction.touch(
                    request,
                    phase="PIV decryption proof (slot 82)",
                    serial="33205814",
                    applet="piv",
                    pin_domain="PIV PIN (supplied, not FIDO)",
                    policy="cached",
                )
            )
            cached = cap.drain()
            self.assertTrue(cached.startswith("\n[TOUCH MAY BE REQUIRED (cached)]"))
            for field in ("alice/key/yk", "33205814", "applet: piv", "PIV PIN"):
                self.assertIn(field, cached)

            self.assertTrue(
                interaction.touch(
                    request,
                    phase="token waiting for touch (slot 82)",
                    serial="33205814",
                    applet="piv",
                    pin_domain="PIV PIN (supplied, not FIDO)",
                    certainty="confirmed",
                )
            )
            confirmed = cap.drain()
            self.assertTrue(confirmed.startswith("\n[TOUCH NOW]"))


class PluginTouchOrdering(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Home(Path(self.tmp.name) / "home")
        self.home.create()
        self.home.private.mkdir(mode=0o700)

    def test_age_landing_apply_and_proof_announce_before_hardware_waits_without_leaking_pin(
        self,
    ):
        secret_pin = "847291"
        secret_mgmt = "0102030405060708090a0b0c0d0e0f101112131415161718"
        schema = {
            "devices": {"yk": {"serial": "33205814"}},
            "credentials": {
                "alice/age": {
                    "type": "age",
                    "purpose": "encryption",
                    "policy": {"maxExposure": "hardware"},
                    "config": {"algorithm": "x25519"},
                }
            },
            "landings": {
                "alice/age/yk": {
                    "type": "age",
                    "credential": "alice/age",
                    "device": "yk",
                    "serial": "33205814",
                    "recipe": "generate-on-card",
                    "config": {
                        "type": "tag",
                        "slot": "82",
                        "pinPolicy": "once",
                        "touchPolicy": "cached",
                    },
                }
            },
        }
        target = {
            "name": "alice/age/yk",
            "kind": "landings",
            "type": "age",
            "attributes": schema["landings"]["alice/age/yk"],
        }
        observed = {
            "identity": "AGE-PLUGIN-YUBIKEY-1STUB",
            "recipient": "age1tag1recipient",
            "type": "tag",
            "pin_policy": "once",
            "touch_policy": "cached",
        }

        with _ProgressCapture() as cap:
            request = {
                "target": target,
                "schema": schema,
                "home": {
                    "root": str(self.home.root),
                    "public": str(self.home.public),
                    "private": str(self.home.private),
                },
                "progress": cap.fd,
            }

            def fake_run_stdin(argv, lines):
                cap.record(" ".join(argv[:3]))
                if argv[:3] == ["ykman", "--device", "33205814"] and "keys" in argv:
                    return b"FAKE-PEM"
                return b""

            def fake_round_trip(
                identity, recipient, *, pin=None, serial=None, on_touch=None
            ):
                cap.record("round_trip")
                if on_touch is not None:
                    on_touch()
                return True, "ok"

            with (
                patch.object(
                    age_landing,
                    "read_secret",
                    side_effect=lambda _r, _d, role: (
                        secret_mgmt if role == "management-key" else secret_pin
                    ),
                ),
                patch.object(age_landing, "observe", side_effect=[None, observed]),
                patch.object(age_landing.tool, "run_stdin", side_effect=fake_run_stdin),
                patch.object(age_landing.p256, "uncompressed_point", return_value=b"p"),
                patch.object(age_landing.p256, "compress", return_value=b"c"),
                patch.object(
                    age_landing.p256, "stub", return_value=observed["identity"]
                ),
                patch.object(
                    age_landing.p256, "recipient", return_value=observed["recipient"]
                ),
                patch.object(age_roundtrip, "round_trip", side_effect=fake_round_trip),
            ):
                age_landing.landing_apply(request)

            events = cap.finish()

        # Order: keygen (no touch) -> TOUCH REQUIRED notice -> certgen ->
        #        TOUCH MAY BE REQUIRED (cached) notice -> round_trip -> TOUCH NOW
        kinds = [kind for kind, _ in events]
        self.assertEqual(kinds, ["call", "notice", "call", "notice", "call", "notice"])
        self.assertIn("[TOUCH REQUIRED]", events[1][1])
        self.assertIn("33205814", events[1][1])
        self.assertIn("applet: piv", events[1][1])
        self.assertIn("[TOUCH MAY BE REQUIRED (cached)]", events[3][1])
        self.assertIn("[TOUCH NOW]", events[5][1])
        all_notices = "\n".join(text for kind, text in events if kind == "notice")
        self.assertNotIn(secret_pin, all_notices)
        self.assertNotIn(secret_mgmt, all_notices)

        # Standalone proof also announces before calling round_trip.
        with _ProgressCapture() as cap:
            request["progress"] = cap.fd
            with (
                patch.object(age_landing, "read_secret", return_value=secret_pin),
                patch.object(
                    age_roundtrip,
                    "round_trip",
                    side_effect=lambda *a, **kw: (cap.record("proof_rt"), (True, "ok"))[
                        1
                    ],
                ),
            ):
                result = age_verbs.proof(request)
            self.assertEqual(result["result"], "proved")
            proof_events = cap.finish()
        self.assertEqual([k for k, _ in proof_events], ["notice", "call"])
        self.assertIn("[TOUCH MAY BE REQUIRED (cached)]", proof_events[0][1])
        self.assertNotIn(secret_pin, proof_events[0][1])

    def test_age_group_proof_announces_immediately_before_hardware_member_only(self):
        secret_pin = "919191"
        schema = {
            "devices": {"yk": {"serial": "33205814"}},
            "credentials": {
                "alice/hw": {
                    "type": "age",
                    "purpose": "encryption",
                    "policy": {"maxExposure": "hardware"},
                },
                "alice/sw": {"type": "age", "purpose": "encryption"},
            },
            "landings": {
                "alice/hw/yk": {
                    "type": "age",
                    "credential": "alice/hw",
                    "device": "yk",
                    "serial": "33205814",
                    "recipe": "generate-on-card",
                    "artifacts": {
                        "secret": "alice/hw/yk",
                        "public": "alice/hw/yk",
                    },
                    "config": {
                        "type": "tag",
                        "slot": "82",
                        "pinPolicy": "once",
                        "touchPolicy": "always",
                    },
                }
            },
            "groups": {
                "team": {
                    "type": "age",
                    "class": "public",
                    "output": "recipients.txt",
                    "members": [
                        {"name": "alice/sw.public"},
                        {"name": "alice/hw.public"},
                    ],
                }
            },
        }
        # Populate minimal generations for both members and the group file.
        for name, box_name in (("alice/sw", "alice/sw"), ("alice/hw", "alice/hw/yk")):
            with generations.stage(self.home.artifact("secret", "age", box_name)) as st:
                (st.path / "identity.txt").write_text("AGE-SECRET-KEY-FAKE\n")
                st.commit()
            with generations.stage(self.home.artifact("public", "age", box_name)) as st:
                (st.path / "recipient.txt").write_text(f"age1fake{name[-2:]}\n")
                st.commit()
        with generations.stage(self.home.artifact("public", "age", "team")) as st:
            (st.path / "recipients.txt").write_text(
                "# alice/sw.public\nage1fakesw\n# alice/hw.public\nage1fakehw\n"
            )
            st.commit()

        with _ProgressCapture() as cap:
            request = {
                "target": {
                    "name": "team",
                    "kind": "groups",
                    "type": "age",
                    "attributes": schema["groups"]["team"],
                },
                "schema": schema,
                "home": {
                    "root": str(self.home.root),
                    "public": str(self.home.public),
                    "private": str(self.home.private),
                },
                "progress": cap.fd,
            }

            def fake_tool_run(argv, *, stdin=b""):
                if "-r" in argv or "-R" in argv:
                    return b"CIPHER"
                cap.record("sw_decrypt")
                return stdin

            def fake_term_decrypt(identity, ciphertext, pin, serial, *, on_touch=None):
                cap.record("hw_decrypt")
                return ciphertext

            with (
                patch.object(age_landing, "read_secret", return_value=secret_pin),
                patch.object(age_roundtrip.tool, "run", side_effect=fake_tool_run),
                patch.object(
                    age_roundtrip.terminal, "decrypt", side_effect=fake_term_decrypt
                ),
                patch.object(
                    age_roundtrip._secrets, "token_bytes", return_value=b"CIPHER"
                ),
            ):
                result = age_group.group_proof(request)
            self.assertEqual(result["result"], "proved")
            events = cap.finish()

        # Software member decrypts with no touch notice; hardware member gets notice right before decrypt.
        self.assertEqual(events[0], ("call", "sw_decrypt"))
        self.assertEqual(events[1][0], "notice")
        self.assertEqual(events[2], ("call", "hw_decrypt"))
        self.assertIn("[TOUCH REQUIRED]", events[1][1])
        self.assertIn("team (alice/hw.public)", events[1][1])
        self.assertIn("33205814", events[1][1])
        self.assertNotIn(secret_pin, events[1][1])

    def test_pgp_landing_proof_announces_before_oct_and_respects_slot_policy(self):
        secret_pin = "654321"
        scoped = {
            "credential": "alice/sig",
            "device": "yk",
            "serial": "33205814",
            "recipe": "copy-to-card",
            "purpose": "signing",
            "touch_policy": "On",
            "can_sign": False,
            "userids": [],
            "certified_by": "alice/root",
        }
        with generations.stage(self.home.artifact("public", "pgp", "alice/sig")) as st:
            (st.path / "cert.pgp").write_text("FAKE-CERT\n")
            st.commit()

        for slot_policy, expected_tag in (
            ("On", "[TOUCH REQUIRED]"),
            ("Cached", "[TOUCH MAY BE REQUIRED (cached)]"),
            (None, "[TOUCH MAY BE REQUIRED]"),
            ("Off", None),
        ):
            with self.subTest(slot_policy=slot_policy), _ProgressCapture() as cap:
                request = {
                    "target": {
                        "name": "alice/sig/yk",
                        "kind": "landings",
                        "type": "pgp",
                        "attributes": {},
                    },
                    "schema": {"credentials": {}},
                    "home": {
                        "root": str(self.home.root),
                        "public": str(self.home.public),
                        "private": str(self.home.private),
                    },
                    "progress": cap.fd,
                }
                observed = {
                    "signature_key": {
                        "fingerprint": "AABBCCDD",
                        "touch_policy": slot_policy,
                    }
                }
                with (
                    patch.object(
                        pgp_proof.card,
                        "resolve_identifier",
                        return_value="0006:33205814",
                    ),
                    patch.object(pgp_proof.card, "status", return_value=observed),
                    patch.object(pgp_proof.card, "read_pin", return_value=secret_pin),
                    patch.object(pgp_proof, "binding_problem", return_value=None),
                    patch.object(pgp_proof.tool, "sq", return_value=""),
                    patch.object(
                        pgp_proof.tool,
                        "run_fd_paths",
                        side_effect=lambda argv, _s: (cap.record("oct_sign"), "SIG")[1],
                    ),
                ):
                    result = pgp_proof.landing_proof(request, lambda _t, _s: scoped)
                self.assertEqual(result["result"], "proved")
                events = cap.finish()
                if expected_tag is None:
                    self.assertEqual(events, [("call", "oct_sign")])
                else:
                    self.assertEqual([k for k, _ in events], ["notice", "call"])
                    self.assertIn(expected_tag, events[0][1])
                    self.assertIn("33205814", events[0][1])
                    self.assertIn("applet: openpgp", events[0][1])
                    self.assertNotIn(secret_pin, events[0][1])

    def test_ssh_piv_and_fido_group_announce_immediately_before_signing(self):
        # 1) SSH PIV challenge respects touchPolicy and announces before session.sign.
        scoped = {
            "device": "yk",
            "serial": "33205814",
            "slot": "9c",
            "pin_policy": "once",
            "touch_policy": "always",
        }
        from yubikit.piv import PIN_POLICY, TOUCH_POLICY

        fake_session = MagicMock()
        fake_session.get_slot_metadata.return_value.pin_policy = PIN_POLICY.ONCE
        fake_session.get_slot_metadata.return_value.touch_policy = TOUCH_POLICY.ALWAYS
        with _ProgressCapture() as cap:
            request = {"target": {"name": "alice/ca/yk"}, "progress": cap.fd}

            def fake_sign(*_a, **_kw):
                cap.record("piv_sign")
                return b"SIG"

            fake_session.sign.side_effect = fake_sign
            fake_device = MagicMock()
            fake_device.open_connection.return_value.__enter__.return_value = (
                MagicMock()
            )
            fake_pub = MagicMock()
            from cryptography.hazmat.primitives.asymmetric import ec

            fake_pub.__class__ = ec.EllipticCurvePublicKey
            fake_pub.curve.name = "secp256r1"
            fake_pub.public_bytes.return_value = b"PUB"
            fake_session.get_certificate.return_value.public_key.return_value = fake_pub
            with (
                patch("cryptid.cards.connect_yubikey", return_value=fake_device),
                patch(
                    "cryptography.hazmat.primitives.serialization.load_ssh_public_key",
                    return_value=fake_pub,
                ),
                patch("yubikit.piv.PivSession", return_value=fake_session),
            ):
                ok, _ = ssh_piv._challenge(
                    scoped, "123456", "ecdsa-sha2-nistp256 AAAA", request=request
                )
            self.assertTrue(ok)
            events = cap.finish()
        self.assertEqual([k for k, _ in events], ["notice", "call"])
        self.assertIn("[TOUCH REQUIRED]", events[0][1])
        self.assertIn("33205814", events[0][1])
        self.assertIn("applet: piv", events[0][1])
        self.assertNotIn("123456", events[0][1])

        # 2) SSH group proof announces right before each FIDO member, not before software ones.
        schema = {
            "credentials": {
                "alice/sw": {"type": "ssh", "purpose": "authentication"},
                "alice/sk": {"type": "ssh", "purpose": "authentication"},
            },
            "landings": {
                "alice/sk/yk": {
                    "type": "ssh",
                    "credential": "alice/sk",
                    "device": "yk",
                    "serial": "33205814",
                    "recipe": "generate-on-card",
                    "artifacts": {
                        "secret": "alice/sk/yk",
                        "public": "alice/sk/yk",
                    },
                    "config": {
                        "discoverable": True,
                        "application": "ssh:alice",
                        "verifyRequired": True,
                        "touchRequired": True,
                    },
                }
            },
            "groups": {
                "hosts": {
                    "type": "ssh",
                    "class": "public",
                    "output": "authorized_keys",
                    "members": [
                        {"name": "alice/sw.public"},
                        {"name": "alice/sk.public"},
                    ],
                }
            },
        }
        from cryptid.plugin_ssh.constants import PRIVATE as SSH_PRIVATE

        for box_name in ("alice/sw", "alice/sk/yk"):
            with generations.stage(self.home.artifact("secret", "ssh", box_name)) as st:
                (st.path / SSH_PRIVATE).write_text("KEY\n")
                st.commit()
        with generations.stage(self.home.artifact("public", "ssh", "hosts")) as st:
            (st.path / "authorized_keys").write_text(
                "# alice/sw.public\nssh-ed25519 AAAA\n# alice/sk.public\nsk-ssh-ed25519@openssh.com BBBB\n"
            )
            st.commit()

        with _ProgressCapture() as cap:
            request = {
                "target": {
                    "name": "hosts",
                    "kind": "groups",
                    "type": "ssh",
                    "attributes": schema["groups"]["hosts"],
                },
                "schema": schema,
                "home": {
                    "root": str(self.home.root),
                    "public": str(self.home.public),
                    "private": str(self.home.private),
                },
                "progress": cap.fd,
            }
            with (
                patch.object(ssh_group.binding, "resolve", return_value="/dev/hidraw0"),
                patch.object(ssh_group.tool, "check_fido_askpass", return_value=None),
                patch.object(
                    ssh_group.sign,
                    "round_trip",
                    side_effect=lambda path, _line: (
                        cap.record(f"sign:{path.parent.parent.name}"),
                        (True, "ok"),
                    )[1],
                ),
            ):
                result = ssh_group.group_proof(request)
            self.assertEqual(result["result"], "proved")
            events = cap.finish()
        self.assertEqual(events[0], ("call", "sign:sw"))
        self.assertEqual(events[1][0], "notice")
        self.assertEqual(events[2], ("call", "sign:yk"))
        self.assertIn("[TOUCH REQUIRED]", events[1][1])
        self.assertIn("hosts (alice/sk.public)", events[1][1])
        self.assertIn("33205814", events[1][1])
        self.assertIn("applet: fido2", events[1][1])

    def test_age_terminal_distinguishes_touch_and_pin_prompts(self):
        # Verify the regex matches age-plugin-yubikey touch notices cleanly.
        self.assertIsNotNone(
            age_terminal._TOUCH_PROMPT.search(
                b"Please touch the YubiKey with serial 33205814"
            )
        )
        self.assertIsNone(
            age_terminal._TOUCH_PROMPT.search(
                b"Enter PIN for YubiKey with serial 33205814 (max 3 tries): "
            )
        )

    def test_ssh_fido_without_touch_required_emits_pin_notice_only(self):
        with _ProgressCapture() as cap:
            request = {"target": {"name": "alice/sk/yk"}, "progress": cap.fd}
            interaction.fido(
                request,
                "FIDO2 signing proof",
                serial="33205814",
                touch_required=False,
                verify_required=True,
            )
            notice = cap.drain()
        self.assertTrue(notice.startswith("\n[FIDO2 PIN]"))
        self.assertNotIn("TOUCH", notice)
        self.assertIn("33205814", notice)
        self.assertIn("FIDO2 PIN", notice)
        # Keep ssh_landing referenced so import is exercised.
        self.assertIsNotNone(ssh_landing.landing_proof)


if __name__ == "__main__":
    unittest.main()
