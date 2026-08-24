"""The plugin contract from core's side: a subprocess, JSON, and a descriptor.

The fake plugin is a real executable that really reads what it is handed, because the
parts of this worth testing are exactly the ones a mock would paper over: that a secret
travels as a file descriptor rather than as text anywhere a process listing or a filesystem
could see it, and that a plugin's failure reaches an operator as words.
"""

import unittest
from pathlib import Path

from cryptid import plugins
from cryptid.home import Home
from cryptid.manifest import Manifest, Target
from fakes import Plugged

PIN = b"471134"

# The whole manifest rides along in every request, so these calls need one. What it says is
# beside the point here: the fake plugin only logs it, and what it means to a plugin that
# reads it is `test_plugin_pgp.py`'s business.
SCHEMA = Manifest({"schemaVersion": 1, "credentials": {}})


def target(name: str = "alice/primary") -> Target:
    return Target(name, "credentials", "fake", {"type": "fake", "class": "secret"})


class Contract(unittest.TestCase):
    def test_a_requirement_is_a_need_or_a_need_with_a_number(self):
        self.assertEqual(plugins.Requirement.parse("vault-unlocked").value, True)
        self.assertEqual(plugins.Requirement.parse({"touch": 2}).value, 2)

    def test_a_requirement_that_is_neither_is_refused(self):
        with self.assertRaises(plugins.PluginError):
            plugins.Requirement.parse({"touch": 2, "pin": "admin"})

    def test_an_action_is_derived_or_generative_and_nothing_else(self):
        with self.assertRaises(plugins.PluginError):
            plugins.Action.parse({"kind": "routine", "summary": "..."})

    def test_a_verb_core_does_not_have_is_refused_before_anything_is_spawned(self):
        with self.assertRaises(plugins.PluginError):
            plugins.call("rotate", target(), SCHEMA, Home(Path("/nonexistent")))


class Invocation(Plugged):
    def setUp(self):
        super().setUp()
        self.home = Home(self.root / "home")
        self.home.create()

    def test_a_plugin_is_told_the_target_and_where_the_home_is(self):
        self.answers(actions=[{"kind": "derived", "summary": "regenerate"}])

        answer = plugins.ask("plan", target(), SCHEMA, self.home)

        [call] = self.calls()
        self.assertEqual(call["verb"], "plan")
        self.assertEqual(call["request"]["target"]["name"], "alice/primary")
        self.assertEqual(call["request"]["home"]["root"], str(self.home.root))
        self.assertEqual(answer.actions[0].kind, plugins.DERIVED)

    def test_a_closed_vault_is_reported_as_no_private_tree_rather_than_a_path(self):
        self.answers()

        plugins.ask("plan", target(), SCHEMA, self.home)

        self.assertIsNone(self.calls()[0]["request"]["home"]["private"])

        self.home.private.mkdir(mode=0o700)
        plugins.ask("plan", target(), SCHEMA, self.home)

        self.assertEqual(
            self.calls()[1]["request"]["home"]["private"], str(self.home.private)
        )

    def test_a_secret_reaches_the_plugin_as_a_descriptor_and_nowhere_else(self):
        self.answers()

        plugins.ask("apply", target(), SCHEMA, self.home, pin=PIN)

        [call] = self.calls()
        self.assertEqual(call["secrets"]["pin"], PIN.decode())
        # What crossed the boundary is a number, not the material.
        self.assertIsInstance(call["request"]["secrets"]["pin"], int)
        self.assertNotIn(PIN.decode(), str(call["request"]))

    def test_a_delivered_descriptor_does_not_leak_into_the_parent(self):
        self.answers()

        before = len(list(Path("/proc/self/fd").iterdir()))
        plugins.ask("apply", target(), SCHEMA, self.home, pin=PIN)

        self.assertEqual(len(list(Path("/proc/self/fd").iterdir())), before)

    def test_a_plugin_that_fails_says_so_in_its_own_words(self):
        self.answers(fail="apply")

        with self.assertRaises(plugins.PluginError) as failure:
            plugins.ask("apply", target(), SCHEMA, self.home)

        self.assertIn("the plugin refused", str(failure.exception))

    def test_a_plugin_that_answers_nonsense_is_a_failure_not_a_crash(self):
        self.answers(gibberish="plan")

        with self.assertRaises(plugins.PluginError):
            plugins.ask("plan", target(), SCHEMA, self.home)

    def test_a_plugin_that_is_not_installed_names_what_was_missing(self):
        missing = Target("x", "credentials", "absent", {"type": "absent"})

        with self.assertRaises(plugins.PluginError) as failure:
            plugins.ask("plan", missing, SCHEMA, self.home)

        self.assertIn("cryptid-plugin-absent", str(failure.exception))


if __name__ == "__main__":
    unittest.main()
