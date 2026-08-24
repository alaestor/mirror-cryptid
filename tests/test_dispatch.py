"""The interaction budget, and the command surface that spends it.

What is worth pinning: the union is totals across the whole target list, the refusal lands
before any mutation, one prompt covers the invocation, and `apply` never runs without the
`plan` that computed the budget.
"""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptid import cli, plugins, session
from cryptid.home import Home
from cryptid.manifest import Manifest, Target
from cryptid.vault import Status, Vault
from fakes import Plugged

MANIFEST = {
    "schemaVersion": 1,
    "vault": {"provider": "fake"},
    "credentials": {
        "alice/primary": {"type": "fake", "class": "secret"},
        "alice/laptop": {"type": "fake", "class": "secret"},
    },
}

DERIVED = [{"kind": "derived", "summary": "regenerate recipients.txt"}]
GENERATIVE = [{"kind": "generative", "summary": "mint a new key"}]


class Container(Vault):
    """A vault that is exactly as open as the test says it is."""

    provider = "fake"

    def __init__(self, home, is_open=False):
        super().__init__(home)
        self.is_open = is_open
        self.passphrases: list[str] = []

    @property
    def container(self):
        return self.home.root / "vault.fake"

    def init(self, passphrase):
        self.is_open = False

    def open(self, passphrase):
        self.passphrases.append(passphrase)
        self.is_open = True

    def close(self):
        self.is_open = False

    def status(self):
        return Status("fake", self.is_open, self.container)

    def rekey(self, passphrase, replacement):
        self.passphrases.append(replacement)


def answer(name, requires=(), actions=()):
    return plugins.Answer(
        target=Target(name, "credentials", "fake", {}),
        requires=tuple(plugins.Requirement.parse(entry) for entry in requires),
        actions=tuple(plugins.Action.parse(entry) for entry in actions),
    )


class Budget(unittest.TestCase):
    def test_touches_are_a_total_across_every_target(self):
        budget = session.Budget.of(
            [
                answer("a", requires=[{"touch": 2}]),
                answer("b", requires=[{"touch": 5}]),
            ]
        )

        self.assertEqual(budget.touches, 7)

    def test_the_same_need_twice_is_still_one_need(self):
        budget = session.Budget.of(
            [
                answer("a", requires=["vault-unlocked", {"card-present": "yubikey"}]),
                answer("b", requires=["vault-unlocked", {"card-present": "yubikey"}]),
            ]
        )

        self.assertEqual(len(budget.requirements), 2)
        self.assertTrue(budget.needs_vault)

    def test_an_invocation_needing_nothing_says_so(self):
        self.assertEqual(session.Budget.of([answer("a")]).describe(), "nothing")


class Prechecks(unittest.TestCase):
    def setUp(self):
        self.home = Home(Path("/nonexistent"))
        self.vault = Container(self.home)
        self.prompts: list[str] = []

    def open(self, is_open=False):
        self.vault.is_open = is_open
        return session.Session(
            self.home,
            self.vault,
            prompt=lambda text: (self.prompts.append(text), "hunter2")[1],
        )

    def test_one_prompt_opens_the_vault_for_the_whole_invocation(self):
        with self.open() as interaction:
            interaction.prepare(session.Budget.of([answer("a", ["vault-unlocked"])]))

        self.assertEqual(self.vault.passphrases, ["hunter2"])
        self.assertEqual(len(self.prompts), 1)

    def test_an_already_open_vault_is_not_asked_about_again(self):
        with self.open(is_open=True) as interaction:
            interaction.prepare(session.Budget.of([answer("a", ["vault-unlocked"])]))

        self.assertEqual(self.prompts, [])

    def test_a_requirement_core_cannot_check_refuses_the_invocation(self):
        with self.open() as interaction:
            with self.assertRaises(session.Refused) as refusal:
                interaction.prepare(
                    session.Budget.of([answer("a", [{"card-present": "yubikey"}])])
                )

        self.assertIn("card-present", str(refusal.exception))
        self.assertEqual(self.prompts, [])

    def test_what_a_session_held_does_not_outlive_it(self):
        interaction = self.open()
        with interaction:
            interaction.secrets["pin"] = b"471134"

        self.assertEqual(interaction.secrets, {})


class Surface(Plugged):
    def setUp(self):
        super().setUp()
        self.home = Home(self.root / "home")
        self.home.create()
        self.vault = Container(self.home, is_open=True)

        for target, replacement in (
            ("Manifest.read", lambda _: Manifest(MANIFEST)),
            ("open_vault", lambda _: self.vault),
        ):
            patcher = patch(f"cryptid.cli.{target}", replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def invoke(self, *argv, answer="y"):
        output = io.StringIO()
        with patch("builtins.input", lambda _: answer):
            with redirect_stdout(output), redirect_stderr(io.StringIO()):
                code = cli.main(["--home", str(self.home.root), *argv])

        return code, output.getvalue()

    def test_plan_calls_no_verb_that_could_mutate(self):
        self.answers(actions=GENERATIVE)

        code, printed = self.invoke("plan", "alice/primary")

        self.assertEqual(code, 0)
        self.assertEqual([call["verb"] for call in self.calls()], ["plan"])
        self.assertIn("mint a new key", printed)

    def test_plan_marks_consequential_work_differently_from_routine_work(self):
        self.answers(actions=DERIVED)
        _, routine = self.invoke("plan", "alice/primary")

        self.assertTrue(routine.startswith("- "))

        self.answers(actions=GENERATIVE)
        _, consequential = self.invoke("plan", "alice/primary")

        self.assertTrue(consequential.startswith("! "))

    def test_apply_plans_every_target_before_it_applies_any(self):
        self.answers(actions=DERIVED)

        code, _ = self.invoke("apply", "alice/primary", "alice/laptop")

        self.assertEqual(code, 0)
        self.assertEqual(
            [call["verb"] for call in self.calls()], ["plan", "plan", "apply", "apply"]
        )

    def test_generative_work_is_not_applied_without_an_answer(self):
        self.answers(actions=GENERATIVE)

        code, _ = self.invoke("apply", "alice/primary", answer="n")

        self.assertEqual(code, 1)
        self.assertNotIn("apply", [call["verb"] for call in self.calls()])

    def test_an_unsatisfiable_requirement_fails_before_anything_is_applied(self):
        self.answers(requires=[{"pin": "admin"}], actions=DERIVED)

        code, _ = self.invoke("apply", "alice/primary")

        self.assertEqual(code, 1)
        self.assertNotIn("apply", [call["verb"] for call in self.calls()])

    def test_a_name_the_schema_does_not_declare_never_reaches_a_plugin(self):
        self.answers()

        code, _ = self.invoke("plan", "alice/primry")

        self.assertEqual(code, 1)
        self.assertEqual(self.calls(), [])

    def test_the_vault_verbs_are_the_backend_the_schema_names(self):
        code, printed = self.invoke("vault", "status")

        self.assertEqual(code, 0)
        self.assertIn("fake", printed)

    def test_the_unbuilt_verbs_are_present_and_say_they_are_unbuilt(self):
        self.assertEqual(self.invoke("verify", "alice/primary")[0], 2)
        self.assertEqual(self.invoke("explain", "alice/primary")[0], 2)


if __name__ == "__main__":
    unittest.main()
