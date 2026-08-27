"""Tier one of ADR-0052, self-tested (plan/07/02): the recording stand-ins are real
executables driving `plugin_yubikey`'s actual subprocess plumbing (`tool.py`,
`provision.py`), not a Python-level mock of it. What each test proves is named in its own
docstring, matching the claims list in the task file.

`age-plugin-yubikey` has no caller in `src/` yet -- the credential-landing path is
plan/09, still a grilling -- so its stand-in is exercised directly, proving the harness
itself is faithful to the pinned CLI's shape, and the provisioning claims that need a
caller are deferred to whichever task lands one, per this task's own last checkbox.
"""

import unittest

from cryptid.plugin_yubikey import provision, tool
from cryptid.plugin_yubikey.constants import OPENPGP, PIV
from cryptid.plugin_yubikey.errors import Refused

from hardware_fakes import HardwareDoubles


class PivProvisioning(HardwareDoubles):
    def test_initial_provisioning_resets_then_sets_every_role_in_order(self):
        self.seed(ykman_devices={"42": {}})

        for step in provision.commands(
            PIV,
            "42",
            {
                "pin": "654321",
                "puk": "87654321",
                "management-key": "0" * 48,
            },
        ):
            step()

        calls = self.calls("ykman")
        self.assertEqual(calls[0]["outcome"], "reset")
        # Every set-step follows the reset, and only the reset -- the sequence is built
        # from the applet's factory default as the "old" value, which the fake would
        # refuse if the ordering were wrong.
        self.assertEqual({call["outcome"] for call in calls[1:]}, {"set"})

        self.assertEqual(
            self.state()["ykman_devices"]["42"]["piv"],
            {"pin": "654321", "puk": "87654321", "management-key": "0" * 48},
        )

    def test_rotation_checks_the_value_actually_in_force_not_the_factory_default(self):
        self.seed(
            ykman_devices={
                "42": {
                    "piv": {
                        "pin": "111111",
                        "puk": "11111111",
                        "management-key": "1" * 48,
                    }
                }
            }
        )

        for step in provision.rotation_commands(
            PIV,
            "42",
            current_values={"pin": "111111"},
            new_values={"pin": "222222"},
        ):
            step()

        self.assertEqual(self.state()["ykman_devices"]["42"]["piv"]["pin"], "222222")

    def test_rotation_refuses_when_the_delivered_current_value_is_stale(self):
        self.seed(
            ykman_devices={
                "42": {"piv": {"pin": "999999", "puk": "x", "management-key": "y"}}
            }
        )

        [step] = provision.rotation_commands(
            PIV, "42", current_values={"pin": "wrong"}, new_values={"pin": "222222"}
        )

        with self.assertRaises(Refused):
            step()

    def test_a_reset_against_an_absent_device_is_refused_not_a_stack_trace(self):
        self.seed(ykman_devices={})

        with self.assertRaises(Refused):
            tool.run(provision.reset_command(PIV, "does-not-exist"))

    def test_no_pin_puk_or_management_key_ever_reaches_argv_or_the_environment_or_disk(
        self,
    ):
        self.seed(ykman_devices={"42": {}})
        secrets = ["654321", "87654321", "f" * 48]

        for step in provision.commands(
            PIV, "42", dict(zip(("pin", "puk", "management-key"), secrets))
        ):
            step()

        self.assert_no_leak(secrets)


class OpenPgpProvisioning(HardwareDoubles):
    def test_initial_provisioning_resets_then_sets_by_descriptor_not_argv(self):
        self.seed(oct_cards={"D2760001240103040006112233440000": {"serial": "112233"}})
        identifier = "D2760001240103040006112233440000"

        for step in provision.commands(
            OPENPGP, identifier, {"user": "sekrit1", "admin": "adminsekrit"}
        ):
            step()

        calls = self.calls("oct")
        self.assertEqual(calls[0]["outcome"], "reset")
        self.assertEqual({call["outcome"] for call in calls[1:]}, {"set"})

        for call in calls:
            for word in call["argv"]:
                self.assertNotIn("sekrit1", word)
                self.assertNotIn("adminsekrit", word)

        self.assertEqual(
            self.state()["oct_cards"][identifier]["openpgp"],
            {"user": "sekrit1", "admin": "adminsekrit"},
        )

    def test_the_general_scan_covers_the_whole_sequence_not_just_asserted_calls(self):
        self.seed(oct_cards={"ident": {"serial": "112233"}})
        secrets = ["userpin123456", "adminpin12345678"]

        for step in provision.commands(
            OPENPGP, "ident", {"user": secrets[0], "admin": secrets[1]}
        ):
            step()

        self.assert_no_leak(secrets)

    def test_resolve_identifier_matches_a_card_by_reported_serial(self):
        self.seed(
            oct_cards={
                "ident-a": {"serial": "111111"},
                "ident-b": {"serial": "222222"},
            }
        )

        self.assertEqual(provision.resolve_identifier(OPENPGP, "222222"), "ident-b")

    def test_resolve_identifier_refuses_a_serial_no_card_reports(self):
        self.seed(oct_cards={"ident-a": {"serial": "111111"}})

        with self.assertRaises(Refused):
            provision.resolve_identifier(OPENPGP, "no-such-serial")


class AgePluginYubikeyStandIn(HardwareDoubles):
    """No `src/` code drives this tool yet (plan/09 is still a grilling), so this proves
    the fake's own fidelity to the pinned CLI shape rather than a cryptid claim."""

    def test_generate_then_identity_round_trips_through_a_slot(self):
        self.seed(age_identities={})

        tool.run(
            [
                "age-plugin-yubikey",
                "--generate",
                "--serial",
                "42",
                "--slot",
                "1",
                "--name",
                "cryptid",
                "--pin-policy",
                "once",
                "--touch-policy",
                "always",
            ]
        )

        identity = tool.run(
            ["age-plugin-yubikey", "--identity", "--serial", "42", "--slot", "1"]
        )
        self.assertIn("AGE-PLUGIN-YUBIKEY-FAKE-42-1", identity)

    def test_identity_for_an_ungenerated_slot_is_refused(self):
        self.seed(age_identities={})

        with self.assertRaises(Refused):
            tool.run(
                ["age-plugin-yubikey", "--identity", "--serial", "42", "--slot", "9"]
            )


if __name__ == "__main__":
    unittest.main()
