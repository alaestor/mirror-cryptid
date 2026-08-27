"""The YubiKey device plugin, as far as it goes.

This plugin is a stub (see `plugin_yubikey/__init__.py`): `plan`, `apply`, `probe`,
`export`, `recover`, and `proof` for a device secret all need a PIN producer resolved to
bytes before this plugin ever sees them, and that resolution is `session.py`'s job, not
implemented yet. What is tested here is what is real: the plumbing (`tool`, `scope`) and
the two verbs that need nothing from a producer (`describe`, and `proof` for the
materialization target, which has no authenticator of its own to check).
"""

import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from cryptid.plugin_yubikey import cli, scope, tool, verbs
from cryptid.plugin_yubikey.errors import Refused


class Tool(unittest.TestCase):
    def test_ykman_builds_an_argv_and_runs_it(self):
        with patch.object(tool, "run", return_value="ok") as run:
            self.assertEqual(tool.ykman("config", "usb", "--list"), "ok")

        run.assert_called_once_with(["ykman", "config", "usb", "--list"])

    def test_oct_builds_an_argv_and_runs_it(self):
        with patch.object(tool, "run", return_value="ok") as run:
            self.assertEqual(tool.oct("pin"), "ok")

        run.assert_called_once_with(["oct", "pin"])

    def test_a_missing_binary_is_refused_rather_than_raised_raw(self):
        with patch("subprocess.run", side_effect=OSError("not found")):
            with self.assertRaises(Refused):
                tool.run(["ykman", "--version"])

    def test_a_nonzero_exit_is_refused_with_stderr(self):
        class Completed:
            returncode = 1
            stdout = b""
            stderr = b"no device found\n"

        with patch("subprocess.run", return_value=Completed()):
            with self.assertRaises(Refused) as refusal:
                tool.run(["ykman", "list"])

        self.assertIn("no device found", str(refusal.exception))


class Scope(unittest.TestCase):
    def test_an_unknown_applet_is_refused(self):
        with self.assertRaises(Refused):
            scope.check_applet("fido2")

    def test_a_known_applet_publishes_its_pin_names(self):
        constraints = scope.check_applet("openpgp")

        self.assertIn("user", constraints)
        self.assertIn("admin", constraints)

    def test_an_unknown_pin_name_is_refused(self):
        with self.assertRaises(Refused):
            scope.check_pin_name("openpgp", "puk")

    def test_a_pin_constraint_is_a_pattern_and_a_description(self):
        pattern, description = scope.check_pin_name("piv", "puk")

        self.assertTrue(pattern.match("12345678"))
        self.assertFalse(pattern.match("1234567"))
        self.assertIn("8", description)


class Verbs(unittest.TestCase):
    def test_describe_names_every_known_applet_and_its_pins(self):
        answer = verbs.describe({})

        self.assertIn("openpgp", answer["applets"])
        self.assertIn("piv", answer["applets"])
        self.assertEqual(set(answer["pins"]["piv"]), {"pin", "puk", "management-key"})

    def test_proof_is_not_applicable_for_the_derived_materialization(self):
        answer = verbs.proof(
            {"target": {"kind": "materializations", "name": "yubikey-primary"}}
        )

        self.assertEqual(answer["result"], "not-applicable")

    def test_proof_for_a_device_secret_answers_honestly_that_it_is_unimplemented(self):
        # Not `not-applicable`: a device secret is squarely this plugin's scope, and
        # ADR-0043 exists so a plugin never claims a target is out of scope when it isn't.
        answer = verbs.proof(
            {"target": {"kind": "deviceSecrets", "name": "yubikey-primary.openpgp"}}
        )

        self.assertEqual(answer["result"], "failed")


class Cli(unittest.TestCase):
    def test_an_unimplemented_verb_is_refused_rather_than_pretended(self):
        # `plan` is a real plugin verb (plugins.VERBS) that this stub does not yet answer.
        code = cli.main(["plan"])

        self.assertEqual(code, 2)

    def test_describe_round_trips_through_stdio(self):
        stdin = io.StringIO(json.dumps({}))
        out = io.StringIO()

        with patch("sys.stdin", stdin), redirect_stdout(out):
            code = cli.main(["describe"])

        self.assertEqual(code, 0)
        self.assertIn("applets", json.loads(out.getvalue()))

    def test_unreadable_stdin_is_refused_legibly(self):
        stdin = io.StringIO("not json")

        with patch("sys.stdin", stdin):
            code = cli.main(["describe"])

        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
