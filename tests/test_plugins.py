"""The plugin contract from core's side: a subprocess, JSON, and a descriptor.

The fake plugin is a real executable that really reads what it is handed, because the
parts of this worth testing are exactly the ones a mock would paper over: that a secret
travels as a file descriptor rather than as text anywhere a process listing or a filesystem
could see it, and that a plugin's failure reaches an operator as words.
"""

import os
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from cryptid import plugins
from cryptid.home import Home
from cryptid.manifest import Manifest, Target
from fakes import Plugged

PIN = b"471134"

# The whole manifest rides along in every request, so these calls need one. What it says is
# beside the point here: the fake plugin only logs it, and what it means to a plugin that
# reads it is `test_plugin_pgp.py`'s business.
SCHEMA = Manifest({"schemaVersion": 1, "credentials": {}})


class Delivery(unittest.TestCase):
    def test_oversized_secret_is_refused_before_allocating_pipes(self):
        with patch.object(os, "pipe") as pipe:
            with self.assertRaises(plugins.PluginError):
                plugins.deliver({"pin": b"x" * (plugins.MAX_SECRET_BYTES + 1)})
        pipe.assert_not_called()

    def test_short_writes_deliver_the_complete_value(self):
        write = os.write
        with patch.object(
            os, "write", side_effect=lambda fd, data: write(fd, data[:2])
        ):
            named, descriptors = plugins.deliver({"pin": b"123456"})
        try:
            self.assertEqual(os.read(named["pin"], 100), b"123456")
        finally:
            for fd in descriptors:
                os.close(fd)

    def test_setup_failure_closes_every_allocated_descriptor(self):
        pipe = os.pipe
        allocated = []

        def allocate():
            pair = pipe()
            allocated.extend(pair)
            return pair

        with (
            patch.object(os, "pipe", side_effect=allocate),
            patch.object(os, "write", side_effect=[1, OSError("failure")]),
        ):
            with self.assertRaises(OSError):
                plugins.deliver({"one": b"x", "two": b"y"})
        for fd in allocated:
            with self.assertRaises(OSError):
                os.fstat(fd)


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

    def test_a_proof_result_is_one_of_the_tri_state(self):
        parsed = plugins.Proof.parse(
            target(), {"result": "proved", "reason": "the round trip succeeded"}
        )

        self.assertEqual(parsed.result, "proved")
        self.assertEqual(parsed.reason, "the round trip succeeded")
        self.assertFalse(parsed.failed)

    def test_not_applicable_is_a_real_answer_and_not_a_failure(self):
        parsed = plugins.Proof.parse(
            target(), {"result": "not-applicable", "reason": "nothing to prove"}
        )

        self.assertFalse(parsed.failed)

    def test_failed_is_the_only_result_that_fails(self):
        self.assertTrue(
            plugins.Proof.parse(target(), {"result": "failed", "reason": "no"}).failed
        )

    def test_anything_else_is_refused_rather_than_guessed_at(self):
        with self.assertRaises(plugins.PluginError):
            plugins.Proof.parse(target(), {"result": "maybe"})


class Invocation(Plugged):
    def setUp(self):
        super().setUp()
        self.home = Home(self.root / "home")
        self.home.create()

    def verb_calls(self):
        return [call for call in self.calls() if call["verb"] != "describe"]

    def test_a_plugin_is_told_the_target_and_where_the_home_is(self):
        self.answers(actions=[{"kind": "derived", "summary": "regenerate"}])

        answer = plugins.ask("plan", target(), SCHEMA, self.home)

        description, call = self.calls()
        self.assertEqual(description["verb"], "describe")
        self.assertEqual(call["verb"], "plan")
        self.assertEqual(call["request"]["target"]["name"], "alice/primary")
        self.assertEqual(call["request"]["home"]["root"], str(self.home.root))
        self.assertEqual(answer.actions[0].kind, plugins.DERIVED)

    def test_public_phase_descriptor_does_not_contaminate_json_or_leak(self):
        self.answers()
        with (
            tempfile.TemporaryFile(mode="w+") as output,
            patch("sys.stdout", output),
            patch.dict(os.environ, {"FAKE_PROGRESS": "1"}),
        ):
            answer = plugins.call("apply", target(), SCHEMA, self.home)
            output.seek(0)
            self.assertEqual(output.read(), "public phase notice\n")
        self.assertIsInstance(answer, dict)
        descriptor = self.verb_calls()[0]["request"]["progress"]
        with self.assertRaises(OSError):
            os.fstat(descriptor)

    def test_recipe_receives_the_requested_operation(self):
        self.answers()
        plugins.call("recipe", target(), SCHEMA, self.home, operation="renew")
        self.assertEqual(self.verb_calls()[0]["request"]["operation"], "renew")

    def test_a_closed_vault_is_reported_as_no_private_tree_rather_than_a_path(self):
        self.answers()

        plugins.ask("plan", target(), SCHEMA, self.home)

        self.assertIsNone(self.verb_calls()[0]["request"]["home"]["private"])

        self.home.private.mkdir(mode=0o700)
        plugins.ask("plan", target(), SCHEMA, self.home)

        self.assertEqual(
            self.verb_calls()[1]["request"]["home"]["private"], str(self.home.private)
        )

    def test_plan_receives_preceding_promised_outputs(self):
        self.answers()

        plugins.ask(
            "plan", target(), SCHEMA, self.home, promised=("alice/root", "recipients")
        )

        self.assertEqual(
            self.verb_calls()[0]["request"]["promised"], ["alice/root", "recipients"]
        )

    def test_plan_receives_preceding_destructive_targets(self):
        self.answers()

        plugins.ask(
            "plan",
            target(),
            SCHEMA,
            self.home,
            prior_destructive=("yubikey-test.piv",),
        )

        self.assertEqual(
            self.verb_calls()[0]["request"]["prior_destructive"],
            ["yubikey-test.piv"],
        )

    def test_a_secret_reaches_the_plugin_as_a_descriptor_and_nowhere_else(self):
        self.answers()

        plugins.ask("apply", target(), SCHEMA, self.home, pin=PIN)

        [call] = self.verb_calls()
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

    def test_success_with_no_json_is_a_failure(self):
        plugins.described("fake", self.home)
        empty = CompletedProcess([], 0, stdout=b"", stderr=b"")
        with (
            patch.object(plugins.subprocess, "run", return_value=empty),
            self.assertRaisesRegex(plugins.PluginError, "answered no usable JSON"),
        ):
            plugins.call("apply", target(), SCHEMA, self.home)

    def test_no_verb_bypasses_contract_negotiation(self):
        self.answers(contract=2.0)
        verbs = (*plugins.VERBS, "recipe", plugins.CARD_PRESENT)
        for verb in verbs:
            with (
                self.subTest(verb=verb),
                self.assertRaisesRegex(plugins.PluginError, "answered contract 2.0"),
            ):
                plugins.call(verb, target(), SCHEMA, self.home)
        self.assertEqual(
            [call["verb"] for call in self.calls()], ["describe"] * len(verbs)
        )

    def test_a_plugin_that_is_not_installed_names_what_was_missing(self):
        missing = Target("x", "credentials", "absent", {"type": "absent"})

        with self.assertRaises(plugins.PluginError) as failure:
            plugins.ask("plan", missing, SCHEMA, self.home)

        self.assertIn("cryptid-plugin-absent", str(failure.exception))

    def test_packaged_dispatch_uses_its_plugin_directory_and_never_falls_back(self):
        bundled = self.root / "bundled"
        bundled.mkdir()
        executable = bundled / "cryptid-plugin-fake"
        with patch.dict(os.environ, {"CRYPTID_PLUGIN_DIR": str(bundled)}):
            with self.assertRaisesRegex(plugins.PluginError, str(executable)):
                plugins.call("describe", target(), SCHEMA, self.home)

            executable.symlink_to(self.root / "bin" / executable.name)
            answer = plugins.call("describe", target(), SCHEMA, self.home)

        self.assertEqual(answer["contract"], plugins.CONTRACT_VERSION)
        self.assertEqual(len(self.calls()), 1)

    def test_plugin_name_cannot_escape_the_bundle(self):
        invalid = Target("x", "credentials", "invalid/../../outside", {})
        with (
            patch.dict(os.environ, {"CRYPTID_PLUGIN_DIR": str(self.root)}),
            patch.object(plugins.subprocess, "run") as run,
            self.assertRaisesRegex(plugins.PluginError, "invalid plugin name"),
        ):
            plugins.call("describe", invalid, SCHEMA, self.home)
        run.assert_not_called()

    def test_an_output_dispatches_to_its_mechanism_owner_not_its_path_type(self):
        # `type` on an output is the artifact it transforms, carried for path derivation
        # only -- dispatch reads `plugin`, the mechanism's owning plugin
        # (plan/09-hardware-credentials/11), not `mechanism` itself: a
        # format-owned mechanism's name (`age-encrypt`) is not its owner's executable name.
        output = Target(
            "revoked-primary",
            "outputs",
            "pgp",
            {"type": "pgp", "mechanism": "fake-thing", "plugin": "fake"},
        )
        self.answers(actions=[{"kind": "derived", "summary": "regenerate"}])

        plugins.ask("plan", output, SCHEMA, self.home)

        self.assertEqual(self.verb_calls()[0]["verb"], "plan")

    def test_prove_asks_the_plugin_and_parses_the_tri_state(self):
        self.answers(proof="proved", reason="the round trip succeeded")

        proved = plugins.prove(target(), SCHEMA, self.home)

        self.assertEqual(proved.result, "proved")
        self.assertEqual(proved.reason, "the round trip succeeded")
        self.assertEqual(self.verb_calls()[0]["verb"], "proof")

    def test_a_malformed_proof_answer_is_a_plugin_error_not_a_crash(self):
        self.answers(proof="maybe")

        with self.assertRaises(plugins.PluginError):
            plugins.prove(target(), SCHEMA, self.home)


class Ceiling(Plugged):
    def setUp(self):
        super().setUp()
        self.home = Home(self.root / "home")
        self.home.create()

    def test_describes_ceiling_is_read_per_verb(self):
        self.answers(requires=["vault-unlocked"])

        ceiling = plugins.ceiling("fake", self.home)

        self.assertEqual(
            [requirement.kind for requirement in ceiling["plan"]], ["vault-unlocked"]
        )
        self.assertEqual(self.calls()[0]["verb"], "describe")

    def test_a_plan_within_its_own_ceiling_prechecks_clean(self):
        self.answers(requires=["vault-unlocked"])

        answer = plugins.ask("plan", target(), SCHEMA, self.home)

        plugins.precheck("plan", answer, "fake", self.home)  # does not raise

    def test_a_ceiling_that_under_declares_its_own_plan_is_a_plugin_error(self):
        # `describe`'s ceiling is fetched once, cached, then the fake is told to answer
        # `plan` with something its own `describe` never claimed for that verb.
        self.answers(requires=[])
        plugins.ceiling("fake", self.home)

        self.answers(requires=["vault-unlocked"])
        answer = plugins.ask("plan", target(), SCHEMA, self.home)

        with self.assertRaises(plugins.PluginError) as failure:
            plugins.precheck("plan", answer, "fake", self.home)

        self.assertIn("beyond its own describe ceiling", str(failure.exception))

    def test_touch_requirement_rejects_invalid_values_and_enforces_numeric_cap(self):
        for bad in ({"touch": False}, {"touch": -1}, {"touch": "two"}):
            with self.subTest(bad=bad), self.assertRaises(plugins.PluginError):
                plugins.Requirement.parse(bad)

        # Boolean capability permits positive estimated touch counts and reports total.
        self.assertEqual(
            plugins.validate_requires(
                "plan",
                (plugins.Requirement("touch", 2),),
                (plugins.Requirement("touch", True),),
                target_type="fake",
                target_name="t",
            ),
            2,
        )
        # Explicit integer ceiling rejects exceeding counts.
        with self.assertRaisesRegex(plugins.PluginError, "touch"):
            plugins.validate_requires(
                "plan",
                (plugins.Requirement("touch", 3),),
                (plugins.Requirement("touch", 1),),
                target_type="fake",
                target_name="t",
            )


if __name__ == "__main__":
    unittest.main()
