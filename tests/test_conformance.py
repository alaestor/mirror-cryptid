"""The conformance harness (plan/06/10): wire-shape assertions over a plugin executable,
never its vocabulary."""

import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from cryptid import cli, conformance, plugins
from cryptid.manifest import Manifest, Target

from fakes import Plugged


class TierSelection(unittest.TestCase):
    """`eligible_tier` is a pure function of a verb's `describe` ceiling --
    never hardcoded, never read off `plan`."""

    def test_vault_only_is_the_fake_tier(self):
        ceiling = (plugins.Requirement("vault-unlocked"),)
        self.assertEqual(conformance.eligible_tier(ceiling), conformance.FAKE)

    def test_no_requirement_is_the_fake_tier(self):
        self.assertEqual(conformance.eligible_tier(()), conformance.FAKE)

    def test_a_pin_or_touch_defaults_to_simulated_not_real(self):
        ceiling = (plugins.Requirement("vault-unlocked"), plugins.Requirement("pin"))
        self.assertEqual(conformance.eligible_tier(ceiling), conformance.SIMULATED)


class Run(Plugged):
    def setUp(self):
        super().setUp()
        self.target = Target(
            name="conformance", kind="credentials", type="fake", attributes={}
        )
        self.manifest = Manifest({})
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)

    def run_report(self, **kwargs) -> conformance.Report:
        return conformance.run(
            "fake", self.target, self.manifest, Path(self.work.name), **kwargs
        )

    def test_read_only_mutation_is_a_contract_failure_even_when_the_verb_refuses(self):
        self.answers(proof="proved")
        original = plugins.call
        for fail in (False, True):

            def mutate(verb, target, model, home, secrets=None):
                if verb == "plan":
                    (home.public / "unexpected").write_text(f"changed {fail}")
                    if fail:
                        raise plugins.PluginError("refused after mutation")
                return original(verb, target, model, home, secrets)

            with (
                self.subTest(fail=fail),
                patch.object(plugins, "call", side_effect=mutate),
            ):
                report = self.run_report()
                self.assertEqual(report.verdict, conformance.Status.NONCONFORMANT)
                self.assertTrue(
                    any(
                        "read-only verb changed" in check.detail
                        for check in report.checks
                    )
                )

    def test_a_fake_answering_the_contract_shape_is_conformant(self):
        self.answers(proof="proved")

        report = self.run_report()

        self.assertEqual(report.verdict, conformance.Status.CONFORMANT)
        # Both vault states are exercised for every fake-tier verb.
        labels = {(check.verb, check.name) for check in report.checks}
        self.assertIn(("plan", "vault-shut"), labels)
        self.assertIn(("plan", "vault-open"), labels)
        self.assertIn(("plan", "after-apply"), labels)

    def test_convergence_rejects_actions_only_when_its_fixture_requires_it(self):
        self.answers(actions=[{"kind": "generative", "summary": "mint"}])
        for converges, status in (
            (True, conformance.Status.NONCONFORMANT),
            (False, conformance.Status.CONFORMANT),
        ):
            with self.subTest(converges=converges):
                report = self.run_report(verbs=("plan", "apply"), converges=converges)
                (check,) = [c for c in report.checks if c.name == "after-apply"]
                self.assertEqual(check.status, status)

    def test_deferred_plan_is_not_convergence(self):
        self.answers()
        original = plugins.call

        def exchange(verb, *args, **kwargs):
            if verb == "plan":
                return {"deferred": "missing input"}
            return original(verb, *args, **kwargs)

        with patch.object(plugins, "call", side_effect=exchange):
            report = self.run_report(verbs=("plan", "apply"), converges=True)
        self.assertEqual(report.verdict, conformance.Status.NONCONFORMANT)
        (check,) = [c for c in report.checks if c.name == "after-apply"]
        self.assertIn("deferred", check.detail)

    def test_action_free_plan_passes_convergence_check(self):
        self.answers()
        report = self.run_report(verbs=("plan", "apply"), converges=True)
        (check,) = [c for c in report.checks if c.name == "after-apply"]
        self.assertEqual(check.status, conformance.Status.CONFORMANT)
        self.assertIn("converged", check.detail)

    def test_advertised_recipes_receive_the_operation_and_reject_empty_steps(self):
        def exchange(verb, *args, **kwargs):
            self.assertEqual(verb, "recipe")
            operation = kwargs["operation"]
            return {"steps": [{"title": "Build"}] if operation == "build" else []}

        description = {
            "verbs": ["recipe"],
            "operations": ["build", "restore"],
        }
        with (
            patch.object(plugins, "described", return_value=description),
            patch.object(plugins, "call", side_effect=exchange),
        ):
            report = self.run_report(verbs=("recipe",))
        checks = {check.name: check.status for check in report.checks}
        self.assertEqual(checks["build"], conformance.Status.CONFORMANT)
        self.assertEqual(checks["restore"], conformance.Status.NONCONFORMANT)

    def test_card_presence_is_hardware_tier_and_rejects_unknown_states(self):
        verb = plugins.CARD_PRESENT
        with (
            patch.object(plugins, "described", return_value={"verbs": [verb]}),
            patch.object(plugins, "call", return_value={"state": "unknown"}) as call,
        ):
            report = self.run_report(verbs=(verb,))
            self.assertEqual(report.checks[-1].status, conformance.Status.SKIPPED)
            call.assert_not_called()
            report = self.run_report(
                verbs=(verb,), enabled_tiers=frozenset({conformance.SIMULATED})
            )
            self.assertEqual(report.checks[-1].status, conformance.Status.NONCONFORMANT)
            call.assert_called_once()

    def test_an_unrecognised_contract_version_is_nonconformant(self):
        self.answers(proof="proved", contract=99)

        report = self.run_report()

        self.assertEqual(report.verdict, conformance.Status.NONCONFORMANT)
        self.assertTrue(any(check.name == "contract" for check in report.checks))

    def test_a_hardware_verb_is_skipped_not_failed(self):
        self.answers(requires=["pin"], proof="proved")

        report = self.run_report()

        # Every verb's ceiling includes 'pin', so only describe runs at fake tier.
        skipped = [
            check
            for check in report.checks
            if check.verb == "apply" and check.status is conformance.Status.SKIPPED
        ]
        self.assertTrue(skipped)
        self.assertEqual(report.verdict, conformance.Status.SKIPPED)

    def test_a_destructive_plan_with_the_vault_shut_is_nonconformant(self):
        self.answers(
            proof="proved",
            actions=[{"kind": "generative", "summary": "reset", "destructive": True}],
        )

        report = self.run_report()

        self.assertEqual(report.verdict, conformance.Status.NONCONFORMANT)
        violated = [
            check
            for check in report.checks
            if check.verb == "plan" and check.name == "vault-shut"
        ]
        self.assertEqual(violated[0].status, conformance.Status.NONCONFORMANT)
        self.assertIn("destructive", violated[0].detail)

    def test_probe_reporting_false_for_a_vault_only_target_is_nonconformant(self):
        self.answers(requires=["vault-unlocked"], proof="proved", exists=False)

        report = self.run_report()

        self.assertEqual(report.verdict, conformance.Status.NONCONFORMANT)
        shut = [
            check
            for check in report.checks
            if check.verb == "probe" and check.name == "vault-shut"
        ]
        self.assertEqual(shut[0].status, conformance.Status.NONCONFORMANT)

    def test_a_hardware_verb_is_skipped_when_its_tier_is_not_registered(self):
        self.answers(requires=["pin"], proof="proved")

        report = self.run_report()

        apply_checks = [check for check in report.checks if check.verb == "apply"]
        self.assertTrue(
            all(check.status is conformance.Status.SKIPPED for check in apply_checks)
        )

    def test_a_hardware_verb_runs_once_its_tier_is_registered(self):
        self.answers(requires=["pin"], proof="proved")

        report = conformance.run(
            "fake",
            self.target,
            self.manifest,
            Path(self.work.name),
            enabled_tiers=frozenset({conformance.SIMULATED}),
        )

        apply_checks = [check for check in report.checks if check.verb == "apply"]
        self.assertTrue(apply_checks)
        self.assertTrue(
            all(check.status is conformance.Status.CONFORMANT for check in apply_checks)
        )

    def test_secrets_reach_the_plugin_by_the_pin_key_the_fixture_names(self):
        self.answers(requires=["pin"], proof="proved")

        conformance.run(
            "fake",
            self.target,
            self.manifest,
            Path(self.work.name),
            enabled_tiers=frozenset({conformance.SIMULATED}),
            secrets={"pin:token.applet.user": b"123456"},
        )

        apply_calls = [call for call in self.calls() if call["verb"] == "apply"]
        self.assertTrue(apply_calls)
        self.assertEqual(apply_calls[0]["secrets"]["pin:token.applet.user"], "123456")

    def test_a_bad_proof_result_is_nonconformant(self):
        self.answers(proof="maybe")

        report = self.run_report()

        self.assertEqual(report.verdict, conformance.Status.NONCONFORMANT)

    def test_a_functional_proof_failure_is_not_a_pass(self):
        self.answers(proof="failed", reason="round trip did not match")
        report = self.run_report()
        (failure,) = [check for check in report.checks if check.verb == "proof"]
        self.assertEqual(failure.status, conformance.Status.NONCONFORMANT)
        self.assertIn("round trip did not match", failure.detail)

    def test_gibberish_is_nonconformant_not_a_crash(self):
        self.answers(proof="proved", gibberish="probe")

        report = self.run_report()

        self.assertEqual(report.verdict, conformance.Status.NONCONFORMANT)


class Fixture(unittest.TestCase):
    def test_rejects_extra_fixture_arguments(self):
        with (
            patch.object(conformance, "run_fixture") as run,
            self.assertRaises(SystemExit) as error,
        ):
            cli.main(["conformance", "one.json", "two.json"])
        self.assertEqual(error.exception.code, 2)
        run.assert_not_called()

    def test_cli_exposes_the_simulated_tier(self):
        with patch.object(conformance, "run_fixture", return_value=0) as run:
            self.assertEqual(
                cli.main(["conformance", "--tier", "simulated", "fixture.json"]), 0
            )
        run.assert_called_once_with(Path("fixture.json"), tiers=["simulated"])

    def test_load_fixture_reads_a_target_and_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            path.write_text(
                json.dumps(
                    {
                        "target": {
                            "name": "alice/laptop-age",
                            "kind": "credentials",
                            "type": "age",
                            "attributes": {"purpose": "encryption"},
                        },
                        "schema": {"schemaVersion": 1},
                    }
                )
            )

            fixture = conformance.load_fixture(path)

            self.assertEqual(fixture.target.plugin, "age")
            self.assertEqual(fixture.target.name, "alice/laptop-age")
            self.assertEqual(fixture.manifest.data["schemaVersion"], 1)
            self.assertEqual(fixture.verbs, (*plugins.VERBS, "recipe"))
            self.assertFalse(fixture.converges)

    def test_convergence_requires_explicit_boolean_and_both_verbs(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            for converges, verbs in (("true", ["plan", "apply"]), (True, ["plan"])):
                with self.subTest(converges=converges, verbs=verbs):
                    path.write_text(
                        json.dumps(
                            {
                                "target": {"type": "age"},
                                "converges": converges,
                                "verbs": verbs,
                            }
                        )
                    )
                    with self.assertRaisesRegex(
                        plugins.PluginError, "requires plan and apply"
                    ):
                        conformance.load_fixture(path)

    def test_load_fixture_reads_secrets_as_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            path.write_text(
                json.dumps(
                    {
                        "target": {"name": "t", "kind": "landings", "type": "pgp"},
                        "schema": {},
                        "secrets": {"pin:token.openpgp.user": "123456"},
                    }
                )
            )

            fixture = conformance.load_fixture(path)

            self.assertEqual(fixture.secrets, {"pin:token.openpgp.user": b"123456"})

    def test_load_fixture_defaults_secrets_to_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            path.write_text(
                json.dumps({"target": {"name": "t", "type": "age"}, "schema": {}})
            )

            fixture = conformance.load_fixture(path)

            self.assertEqual(fixture.secrets, {})


class TierRegistration(unittest.TestCase):
    def test_tiers_from_env_parses_a_comma_separated_list(self):
        result = conformance.tiers_from_env({conformance.TIER_ENV: "simulated, real"})
        self.assertEqual(result, frozenset({"simulated", "real"}))

    def test_tiers_from_env_is_empty_by_default(self):
        self.assertEqual(conformance.tiers_from_env({}), frozenset())

    def test_an_output_fixture_dispatches_through_its_mechanisms_owner(self):
        # `type` names the transformed artifact's plugin (path derivation); the
        # harness has to run the plugin that *owns the mechanism* the fixture is actually
        # about, named by `plugin` -- not `mechanism` itself, since
        # `pgp-revoke` is not an executable name.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            path.write_text(
                json.dumps(
                    {
                        "target": {
                            "name": "revoked-primary",
                            "kind": "outputs",
                            "type": "pgp",
                            "attributes": {
                                "type": "pgp",
                                "mechanism": "pgp-revoke",
                                "plugin": "pgp",
                            },
                        },
                        "schema": {"schemaVersion": 1},
                    }
                )
            )

            fixture = conformance.load_fixture(path)

            self.assertEqual(fixture.target.plugin, "pgp")
            self.assertEqual(fixture.target.type, "pgp")


if __name__ == "__main__":
    unittest.main()
