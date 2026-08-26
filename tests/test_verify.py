"""The three-way diff, against a real credential rather than a described one.

`verify`'s whole claim is that it reconciles the schema against what is *actually* on disk,
so these mint a real PGP primary with the real `sq` and then damage the app home in the
specific ways the invariant has opinions about. A fake plugin could not tell the difference
between healing a record and inventing one.
"""

import shutil
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from cryptid import generations, verify
from cryptid.home import Refused
from test_plugin_pgp import TARGET, Plugin, have_sq


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class Verify(Plugin):
    def setUp(self):
        super().setUp()
        self.open_vault()
        self.run_verb("apply")
        # `verify` goes through core, which spawns the plugin rather than importing it.
        self.on_path()

    def verified(self, *names):
        return verify.run(list(names or [TARGET]), self.manifest, self.home)

    def levels(self, findings):
        return {finding.level for finding in findings}

    def messages(self, findings):
        return " | ".join(finding.message for finding in findings)

    def secret(self):
        return generations.current(self.home.artifact("secret", "pgp", TARGET))

    def public(self):
        return generations.current(self.home.artifact("public", "pgp", TARGET))


class Agreement(Verify):
    def test_a_freshly_applied_credential_verifies_clean(self):
        findings = self.verified()

        self.assertNotIn(verify.Level.PROBLEM, self.levels(findings))
        self.assertFalse(verify.failed(findings))

    def test_it_confirms_the_declared_algorithm_against_the_certificate(self):
        self.assertIn("algorithm is 'ed25519'", self.messages(self.verified()))


class RecordIsACache(Verify):
    """Recorded-versus-observed drift heals; declared-versus-observed drift never does."""

    def test_deleted_metadata_is_rebuilt_from_the_directory_name(self):
        # Losing the records must be annoying, not fatal. The write timestamp is in the
        # directory name, so there is nothing to invent.
        for generation in (self.secret(), self.public()):
            (generation.path / generations.METADATA).unlink()

        findings = self.verified()

        self.assertIn(verify.Level.HEALED, self.levels(findings))
        self.assertEqual(self.secret().metadata().created, self.secret().written)
        self.assertEqual(self.public().metadata().created, self.public().written)

    def test_unparseable_metadata_is_rebuilt_too(self):
        (self.secret().path / generations.METADATA).write_text("this is not a record\n")

        self.assertIn(verify.Level.HEALED, self.levels(self.verified()))
        self.assertEqual(self.secret().metadata().created, self.secret().written)

    def test_healing_is_idempotent_and_silent_the_second_time(self):
        (self.public().path / generations.METADATA).unlink()

        self.assertIn(verify.Level.HEALED, self.levels(self.verified()))
        self.assertNotIn(verify.Level.HEALED, self.levels(self.verified()))

    def test_the_whole_record_can_be_lost_and_verify_still_passes(self):
        for generation in (self.secret(), self.public()):
            (generation.path / generations.METADATA).unlink()

        self.assertFalse(verify.failed(self.verified()))

    def test_declared_versus_observed_drift_is_reported_and_never_healed(self):
        # The schema says one algorithm, the certificate says another. That is a real
        # problem needing a human plan and apply; healing it silently would be the policy
        # branching ADR-0003 forbids.
        self.schema["credentials"][TARGET]["config"]["algorithm"] = "rsa4096"
        self.manifest = type(self.manifest)(self.schema)

        findings = self.verified()

        self.assertTrue(verify.failed(findings))
        self.assertIn("will not heal it", self.messages(findings))
        self.assertNotIn(verify.Level.HEALED, self.levels(findings))

    def test_a_reported_problem_changes_nothing_on_disk(self):
        self.schema["credentials"][TARGET]["config"]["algorithm"] = "rsa4096"
        self.manifest = type(self.manifest)(self.schema)
        before = sorted(path.name for path in self.public().path.iterdir())

        self.verified()

        self.assertEqual(
            sorted(path.name for path in self.public().path.iterdir()), before
        )


class DeclaredArtifactsExist(Verify):
    def test_a_declared_credential_with_nothing_observed_is_a_problem(self):
        shutil.rmtree(self.home.public / "pgp")
        shutil.rmtree(self.home.private / "pgp")

        findings = self.verified()

        self.assertTrue(verify.failed(findings))
        self.assertIn("nothing was observed", self.messages(findings))

    def test_a_closed_vault_says_the_secret_half_went_unread(self):
        # Not "the key is missing": the vault is shut, and verify declines to open it.
        shutil.rmtree(self.home.private)

        findings = self.verified()

        self.assertFalse(verify.failed(findings))
        self.assertIn("the secret half was not read", self.messages(findings))


class SecretsStayInTheVault(Verify):
    def test_a_key_copied_into_the_public_tree_is_caught(self):
        # Which filenames are secret is the plugin's to say, via `describe`. Core enforces
        # the box and never guesses what goes in it.
        shutil.copy(self.secret().path / "key.pgp", self.public().path / "key.pgp")

        findings = self.verified()

        self.assertTrue(verify.failed(findings))
        self.assertIn("secret material is outside the vault", self.messages(findings))

    def test_the_public_artifacts_are_not_mistaken_for_a_leak(self):
        # One credential legitimately produces artifacts on both sides of the boundary:
        # the revocation certificate is public on purpose.
        self.assertFalse(verify.failed(self.verified()))


class Expiry(Verify):
    """Moving the clock rather than the key, since the certificate's date is `sq`'s."""

    def expires(self) -> datetime:
        return verify.parse(self.run_verb("probe")["facts"]["expires"])

    def test_a_distant_expiry_is_merely_reported(self):
        findings = self.verified()

        self.assertNotIn(verify.Level.WARNING, self.levels(findings))
        self.assertIn("expires on", self.messages(findings))

    def test_an_imminent_expiry_warns_without_failing(self):
        with patch.object(
            verify, "now", return_value=self.expires() - timedelta(days=3)
        ):
            findings = self.verified()

        self.assertIn(verify.Level.WARNING, self.levels(findings))
        self.assertFalse(verify.failed(findings))

    def test_the_window_edge_is_a_warning_rather_than_silence(self):
        just_inside = self.expires() - verify.WARNING_WINDOW + timedelta(hours=1)

        with patch.object(verify, "now", return_value=just_inside):
            self.assertIn(verify.Level.WARNING, self.levels(self.verified()))

    def test_an_expiry_already_past_is_a_problem(self):
        with patch.object(
            verify, "now", return_value=self.expires() + timedelta(days=1)
        ):
            findings = self.verified()

        self.assertTrue(verify.failed(findings))
        self.assertIn("expired on", self.messages(findings))


class Touchless(Verify):
    """Cheap and touchless by definition. If this stops holding, something is misplaced."""

    def test_it_never_prompts(self):
        with patch("builtins.input", side_effect=AssertionError("verify prompted")):
            with patch(
                "getpass.getpass", side_effect=AssertionError("verify prompted")
            ):
                self.verified()

    def test_it_does_not_open_a_closed_vault(self):
        shutil.rmtree(self.home.private)

        self.verified()

        self.assertFalse(self.home.private.exists())

    def test_a_probe_that_asks_for_interaction_fails_the_run(self):
        # A probe claiming a touch would make verify's cheap/automatic/touchless invariant
        # false for that plugin. Saying so beats quietly becoming an operation that prompts.
        real = verify.plugins.call

        def demanding(verb, *arguments, **keywords):
            answered = real(verb, *arguments, **keywords)
            if verb == "probe":
                answered["requires"] = [{"touch": 1}]
            return answered

        with patch.object(verify.plugins, "call", demanding):
            findings = self.verified()

        self.assertTrue(verify.failed(findings))
        self.assertIn("verify is touchless", self.messages(findings))


class Reporting(Verify):
    def test_a_finding_reads_as_one_line(self):
        for finding in self.verified():
            self.assertNotIn("\n", finding.describe())
            self.assertIn(TARGET, finding.describe())

    def test_an_undeclared_name_is_refused_rather_than_reported(self):
        # Exact declared names only: verify resolves against the schema like every other
        # command, and a typo is not a finding.
        with self.assertRaises(Exception):
            self.verified("alice/nonexistent")


class Layout(unittest.TestCase):
    def test_a_closed_vault_hides_the_secret_tree_from_healing(self):
        # `heal` walks both trees; the secret one simply is not there with the vault shut,
        # and that has to be a skip rather than a crash.
        from cryptid.home import Home

        home = Home(Path("/nonexistent"))

        with self.assertRaises(Refused):
            home.artifact("secret", "pgp", TARGET)


if __name__ == "__main__":
    unittest.main()
