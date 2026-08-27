"""The YubiKey device plugin, as far as it goes.

This plugin is still partial (see `plugin_yubikey/__init__.py`): `probe`, `export`,
`recover`, and `proof` for a device secret are not implemented, and `plan`/`apply` only
answer the never-provisioned case -- an applet already on file needs the
reset-versus-rotation classification `scope.py` does not have yet. What is tested here is
what is real: the plumbing (`tool`, `scope`, `provision`), `describe`, `proof` for the
materialization target, and `plan`/`apply` for a `deviceSecrets` target's initial
provisioning.
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptid import generations, roles
from cryptid.home import Home
from cryptid.plugin_yubikey import cli, provision, scope, tool, verbs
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


class Provision(unittest.TestCase):
    def test_printable_sequence_starts_with_a_reset_and_names_every_role(self):
        sequence = provision.printable_sequence("openpgp", ["admin", "user"])

        self.assertIn("factory-reset", sequence[0]["argv"])
        self.assertEqual(len(sequence), 3)

    def test_commands_carries_each_value_by_environment_never_by_argv(self):
        (_, reset_env), (argv, env) = provision.commands("piv", {"pin": "123456"})

        self.assertEqual(reset_env, {})
        self.assertNotIn("123456", argv)
        self.assertEqual(env, {"YKMAN_PIV_PIN": "123456"})

    def test_an_unknown_role_is_refused(self):
        with self.assertRaises(Refused):
            provision.set_command("openpgp", "puk")


def deliver(text: str) -> int:
    """A read-end descriptor holding `text`, the shape `request["secrets"]` carries."""
    read, write = os.pipe()
    os.write(write, text.encode())
    os.close(write)
    return read


class PlanAndApply(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Home(Path(self.directory.name))
        self.home.create()
        self.target = {
            "kind": "deviceSecrets",
            "name": "yubikey-primary.openpgp",
            "attributes": {
                "device": "yubikey-primary",
                "applet": "openpgp",
                "pins": {
                    "admin": {"prompt": False, "command": ["echo", "12345678"]},
                    "user": {"prompt": True, "command": None},
                },
            },
        }

    def request(self, **secrets):
        return {
            "target": self.target,
            "home": {"root": str(self.home.root), "private": None},
            "secrets": secrets,
        }

    def test_plan_requires_the_vault_and_a_new_pin_per_role(self):
        answer = verbs.plan(self.request())

        self.assertIn("vault-unlocked", answer["requires"])
        self.assertIn({"new-pin": "yubikey-primary.openpgp.admin"}, answer["requires"])
        self.assertIn({"new-pin": "yubikey-primary.openpgp.user"}, answer["requires"])
        self.assertTrue(answer["actions"][0]["commands"])

    def test_plan_refuses_an_already_provisioned_applet(self):
        self.home.private.mkdir(exist_ok=True)
        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")
        with generations.stage(artifact) as staged:
            (staged.path / roles.FILE).write_text(roles.render({"admin": "12345678"}))
            staged.commit()

        with self.assertRaises(Refused):
            verbs.plan(self.request())

    def test_apply_refuses_when_the_vault_is_closed(self):
        with self.assertRaises(Refused):
            verbs.apply(self.request())

    def test_apply_persists_before_touching_the_token(self):
        self.home.private.mkdir(exist_ok=True)
        order: list[str] = []

        def record(argv, env=None):
            order.append("token")
            return ""

        artifact = scope.device_secret_artifact(self.home, "yubikey-primary", "openpgp")

        with patch.object(tool, "run", side_effect=record):
            answer = verbs.apply(
                self.request(
                    **{
                        "new-pin:yubikey-primary.openpgp.admin": deliver("12345678"),
                        "new-pin:yubikey-primary.openpgp.user": deliver("123456"),
                    }
                )
            )

        self.assertEqual(order, ["token", "token", "token"])
        self.assertIn("provisioned", answer["actions"][0]["summary"])
        self.assertEqual(
            roles.current(artifact), {"admin": "12345678", "user": "123456"}
        )

    def test_apply_refuses_a_producer_output_that_fails_the_published_constraint(self):
        # The deferred 4th schema refusal (plan/08's task list, item 3): a producer's
        # output is unknowable until it runs, so this is checked at the top of `apply`,
        # never at `plan` time (ADR-0059).
        self.home.private.mkdir(exist_ok=True)

        with patch.object(tool, "run", return_value=""):
            with self.assertRaises(Refused) as refusal:
                verbs.apply(
                    self.request(
                        **{
                            "new-pin:yubikey-primary.openpgp.admin": deliver("short"),
                            "new-pin:yubikey-primary.openpgp.user": deliver("123456"),
                        }
                    )
                )

        self.assertIn("admin", str(refusal.exception))

    def test_apply_refuses_when_a_producer_never_delivered(self):
        self.home.private.mkdir(exist_ok=True)

        with self.assertRaises(Refused):
            verbs.apply(self.request())


if __name__ == "__main__":
    unittest.main()
