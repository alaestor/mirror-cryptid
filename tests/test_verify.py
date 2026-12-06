"""The three-way diff, against a real credential rather than a described one.

`verify`'s whole claim is that it reconciles the schema against what is *actually* on disk,
so these mint a real PGP primary with the real `sq` and then damage the app home in the
specific ways the invariant has opinions about. A fake plugin could not tell the difference
between healing a record and inventing one.
"""

import shutil
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from cryptid import generations, manifest, verify
from cryptid.home import Refused
from test_plugin_pgp import GROUP_MEMBERS, TARGET, Plugin, group_schema, have_sq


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

    def test_carries_the_plugins_own_findings(self):
        # `algorithm` and `expiry` are pgp's own to judge; this only checks
        # that `verify` carries whatever `probe` returned rather than judging them itself
        # — the judgment itself is `test_plugin_pgp.Judgment`'s to cover.
        self.assertIn("algorithm is 'ed25519'", self.messages(self.verified()))


class MetadataIntegrity(Verify):
    """Publication history cannot be reconstructed from payload observations."""

    def test_deleted_metadata_is_reported_without_inventing_operation_identity(self):
        for generation in (self.secret(), self.public()):
            (generation.path / generations.METADATA).unlink()

        findings = self.verified()

        self.assertTrue(verify.failed(findings))
        for generation in (self.secret(), self.public()):
            self.assertFalse((generation.path / generations.METADATA).exists())

    def test_unparseable_metadata_is_preserved_for_reconciliation(self):
        record = self.secret().path / generations.METADATA
        damaged = record.read_text() + "this is not a record\n"
        record.write_text(damaged)
        self.assertTrue(verify.failed(self.verified()))
        self.assertEqual(record.read_text(), damaged)

    def test_unresolved_metadata_is_reported_on_every_verification(self):
        (self.public().path / generations.METADATA).unlink()

        for _ in range(2):
            self.assertTrue(verify.failed(self.verified()))

    def test_verify_then_apply_never_accepts_damaged_pairing_metadata(self):
        for generation in (self.secret(), self.public()):
            record = generation.path / generations.METADATA
            record.write_text(record.read_text() + "damaged line\n")
        self.assertTrue(verify.failed(self.verified()))
        with self.assertRaises(Refused):
            self.run_verb("apply")
        for side in ("secret", "public"):
            self.assertEqual(
                len(generations.read(self.home.artifact(side, "pgp", TARGET))), 1
            )

    def test_damaged_same_second_pairs_never_become_legacy_timestamp_pairs(self):
        for matched in (False, True):
            for damaged_sides in ((0,), (1,), (0, 1)):
                for missing in (False, True):
                    with self.subTest(
                        matched=matched, damaged_sides=damaged_sides, missing=missing
                    ):
                        name = f"pair-{matched}-{''.join(map(str, damaged_sides))}-{missing}"
                        boxes = [
                            self.home.artifact(side, "pgp", name)
                            for side in ("secret", "public")
                        ]
                        operations = ("same", "same" if matched else "different")
                        for box, operation in zip(boxes, operations, strict=True):
                            with generations.stage(
                                box, written="20260912T120000", operation=operation
                            ) as staged:
                                (staged.path / "payload").write_text("synthetic")
                        self.assertEqual(generations.orphaned(*boxes) is None, matched)
                        for index in damaged_sides:
                            box = boxes[index]
                            record = (
                                generations.current(box).path / generations.METADATA
                            )
                            if missing:
                                record.unlink()
                            else:
                                record.write_text(record.read_text() + "damaged line\n")
                        target = manifest.Target(name, "credentials", "pgp", {})
                        findings = verify.metadata_findings(target, self.home)
                        self.assertEqual(len(findings), len(damaged_sides))
                        self.assertTrue(verify.failed(findings))
                        with self.assertRaises(Refused):
                            generations.orphaned(*boxes)

    def test_declared_versus_observed_drift_is_reported_and_never_healed(self):
        # The schema says one algorithm, the certificate says another. That is a real
        # problem needing a human plan and apply; healing it silently would be the policy
        # branching this module forbids.
        self.schema["credentials"][TARGET]["config"]["algorithm"] = "rsa4096"
        self.manifest = type(self.manifest)(self.schema)

        findings = self.verified()

        self.assertTrue(verify.failed(findings))
        self.assertIn("will not heal it", self.messages(findings))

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


class DeclaredExistsTriState(unittest.TestCase):
    """`declared_exists` as a pure function -- no real plugin, since the tri-state it
    interprets is `probe`'s to report and core's only job is not to misread it. A real,
    vault-closed `Home` still stands in for `home`, since the "secret half unread"
    warning it can add for a `class: secret` target does look at `vault_is_open`.
    """

    def setUp(self):
        from cryptid.home import Home

        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Home(Path(self.directory.name))
        self.home.create()

    def target(self, **attributes):
        return manifest.Target(
            name="yubikey-primary.openpgp",
            kind="deviceSecrets",
            type="yubikey",
            attributes={"class": "secret", **attributes},
        )

    def test_exists_true_is_ok(self):
        findings = verify.declared_exists(self.target(), {"exists": True}, self.home)

        self.assertEqual(findings[0].level, verify.Level.OK)

    def test_exists_false_is_a_problem(self):
        findings = verify.declared_exists(self.target(), {"exists": False}, self.home)

        self.assertEqual(findings[0].level, verify.Level.PROBLEM)
        self.assertIn("never been applied", findings[0].message)

    def test_exists_none_is_a_warning_not_a_problem(self):
        # A target with no public half (a device secret, a materialization) cannot say
        # whether it exists with the vault shut -- that is "unknown," not "missing," and
        # must not read as the same PROBLEM a genuinely absent target gets.
        findings = verify.declared_exists(self.target(), {"exists": None}, self.home)

        self.assertEqual(findings[0].level, verify.Level.WARNING)
        self.assertNotIn(verify.Level.PROBLEM, {finding.level for finding in findings})
        self.assertIn("could not observe whether it exists", findings[0].message)

    def test_exists_missing_from_facts_is_treated_as_none(self):
        # A probe that omits the key entirely reads the same as an explicit `None` --
        # `.get` already gives us that, this just pins the behaviour.
        findings = verify.declared_exists(self.target(), {}, self.home)

        self.assertEqual(findings[0].level, verify.Level.WARNING)

    def test_a_hardware_exposure_credential_is_observed_at_its_landing(self):
        credential = manifest.Target(
            name="alice/card-login",
            kind="credentials",
            type="fake",
            attributes={"class": "secret", "policy": {"maxExposure": "hardware"}},
        )

        schema = {
            "landings": {
                "alice/key/token": {
                    "credential": credential.name,
                    "recipe": "generate-on-card",
                }
            }
        }
        for exists, expected in (
            (False, verify.Level.PROBLEM),
            (True, verify.Level.OK),
        ):
            with self.subTest(exists=exists):
                findings = verify.declared_exists(
                    credential, {"exists": exists}, self.home, schema
                )
                self.assertEqual([finding.level for finding in findings], [expected])

    def test_generated_public_selector_requires_the_stored_payload(self):
        credential = "alice/card-login"
        landing = f"{credential}/token"
        target = manifest.Target(
            name=f"{credential}.public",
            kind="artifacts",
            type="fake",
            attributes={
                "credential": credential,
                "class": "public",
                "payload": "key.pub",
            },
        )
        schema = {
            "landings": {
                landing: {"credential": credential, "recipe": "generate-on-card"}
            }
        }
        box = self.home.prospective("public", "fake", landing)
        with generations.stage(box) as stage:
            (stage.path / "landing.json").touch()
        self.assertEqual(
            verify.declared_exists(target, {"exists": True}, self.home, schema)[
                0
            ].level,
            verify.Level.PROBLEM,
        )
        (stage.generation.path / "key.pub").touch()
        self.assertEqual(
            verify.declared_exists(target, {"exists": False}, self.home, schema)[
                0
            ].level,
            verify.Level.OK,
        )

    def test_a_landings_exists_none_does_not_blame_the_vault(self):
        # A landing's `exists: null` has nothing to do with the vault -- the
        # token may simply not be present, or its applet may need a PIN cryptid does not
        # hold. `probe` stays promptless either way rather than asking for it.
        landing = manifest.Target(
            name="alice/token/yubikey-primary",
            kind="landings",
            type="fake",
            attributes={"class": "secret"},
        )

        findings = verify.declared_exists(landing, {"exists": None}, self.home)

        self.assertEqual(findings[0].level, verify.Level.WARNING)
        self.assertNotIn("the vault is closed", findings[0].message)
        self.assertIn("PIN cryptid does not hold", findings[0].message)


class StaleLanding(unittest.TestCase):
    """`stale_landing` as a pure function -- like `declared_exists` above, `probe`'s job
    is to report `facts["generation"]`, and this checks only that verify reads it right
    against what is actually current on disk.
    """

    def setUp(self):
        from cryptid.home import Home

        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Home(Path(self.directory.name))
        self.home.create()

    def target(self):
        return manifest.Target(
            name="alice/token/yubikey-primary",
            kind="landings",
            type="fake",
            attributes={"class": "secret"},
        )

    def land(self, written: str, artifact_class: str = "public"):
        artifact = self.home.artifact(
            artifact_class, "fake", "alice/token/yubikey-primary"
        )
        with generations.stage(artifact, written=written) as staging:
            pass
        return staging.generation

    def test_no_generation_fact_says_nothing(self):
        # A plugin that does not yet report `facts["generation"]` (none does, this
        # session) must not have a PROBLEM invented for it.
        self.land("20250101T000000")

        findings = verify.stale_landing(self.target(), {}, self.home)

        self.assertEqual(findings, [])

    def test_nothing_current_on_disk_says_nothing(self):
        # Nothing to compare the observed generation against yet -- not a problem, just
        # not this function's to report (`declared_exists` already covers "missing").
        findings = verify.stale_landing(
            self.target(), {"generation": "20250101T000000@1"}, self.home
        )

        self.assertEqual(findings, [])

    def test_matching_the_current_generation_says_nothing(self):
        current = self.land("20250101T000000")

        findings = verify.stale_landing(
            self.target(), {"generation": current.name}, self.home
        )

        self.assertEqual(findings, [])

    def test_a_generation_behind_current_is_a_problem_not_healed_drift(self):
        self.land("20250101T000000")
        current = self.land("20250201T000000")

        findings = verify.stale_landing(
            self.target(), {"generation": "20250101T000000@1"}, self.home
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].level, verify.Level.PROBLEM)
        self.assertIn(current.name, findings[0].message)
        self.assertIn("re-apply", findings[0].message)

    def test_a_non_landings_target_is_not_this_functions_business(self):
        target = manifest.Target(
            name="alice/token",
            kind="credentials",
            type="fake",
            attributes={"class": "secret"},
        )

        findings = verify.stale_landing(
            target, {"generation": "some-other-generation@9"}, self.home
        )

        self.assertEqual(findings, [])


class ParseCadence(unittest.TestCase):
    """`parse_cadence` as a pure function -- `rotationCadence`'s own grammar."""

    def test_never_is_none(self):
        self.assertIsNone(verify.parse_cadence("never"))

    def test_years_months_weeks_days(self):
        self.assertEqual(verify.parse_cadence("1y"), timedelta(days=365))
        self.assertEqual(verify.parse_cadence("13mo"), timedelta(days=390))
        self.assertEqual(verify.parse_cadence("2w"), timedelta(days=14))
        self.assertEqual(verify.parse_cadence("5d"), timedelta(days=5))

    def test_an_unrecognized_duration_is_refused(self):
        with self.assertRaises(Refused):
            verify.parse_cadence("bogus")

    def test_a_bare_number_is_refused(self):
        with self.assertRaises(Refused):
            verify.parse_cadence("13")


class RotationOverdue(unittest.TestCase):
    """`rotation_overdue` as a pure function -- measured against the
    credential's current generation's own `created` timestamp, not any other clock.
    """

    def setUp(self):
        from cryptid.home import Home

        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Home(Path(self.directory.name))
        self.home.create()

    def target(self, cadence="13mo"):
        return manifest.Target(
            name="alice/primary",
            kind="credentials",
            type="fake",
            attributes={"class": "public", "policy": {"rotationCadence": cadence}},
        )

    def create(self, created: str, artifact_class: str = "public"):
        artifact = self.home.artifact(artifact_class, "fake", "alice/primary")
        with generations.stage(
            artifact,
            written=created,
            metadata=generations.Metadata(created=created),
        ):
            pass

    def test_never_never_fires(self):
        self.create(generations.now())

        findings = verify.rotation_overdue(self.target(cadence="never"), self.home)

        self.assertEqual(findings, [])

    def test_no_generation_says_nothing(self):
        findings = verify.rotation_overdue(self.target(), self.home)

        self.assertEqual(findings, [])

    def test_within_cadence_is_ok(self):
        self.create(generations.now())

        findings = verify.rotation_overdue(self.target(cadence="13mo"), self.home)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].level, verify.Level.OK)
        self.assertEqual(findings[0].name, "rotation-overdue")

    def test_past_cadence_is_a_warning(self):
        old = (datetime.now(UTC) - timedelta(days=400)).strftime(generations.TIMESTAMP)
        self.create(old)

        findings = verify.rotation_overdue(self.target(cadence="13mo"), self.home)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].level, verify.Level.WARNING)
        self.assertIn("past its 13mo cadence", findings[0].message)

    def test_past_cadence_still_applies_to_a_side_selector(self):
        old = (datetime.now(UTC) - timedelta(days=400)).strftime(generations.TIMESTAMP)
        self.create(old)
        target = manifest.Target(
            name="alice/primary.public",
            kind="artifacts",
            type="fake",
            attributes={
                "credential": "alice/primary",
                "class": "public",
                "policy": {"rotationCadence": "13mo"},
            },
        )

        findings = verify.rotation_overdue(target, self.home)

        self.assertEqual(
            [finding.level for finding in findings], [verify.Level.WARNING]
        )

    def test_invalid_hand_edited_metadata_uses_the_generation_timestamp(self):
        old = (datetime.now(UTC) - timedelta(days=400)).strftime(generations.TIMESTAMP)
        self.create(old)
        artifact = self.home.artifact("public", "fake", "alice/primary")
        (generations.current(artifact).path / generations.METADATA).write_text(
            "created: not-a-timestamp\n"
        )
        findings = verify.rotation_overdue(self.target(cadence="13mo"), self.home)
        self.assertEqual(findings[0].level, verify.Level.WARNING)

    def test_a_non_credentials_target_is_not_this_functions_business(self):
        target = manifest.Target(
            name="alice/token/yubikey-primary",
            kind="landings",
            type="fake",
            attributes={"class": "secret"},
        )

        findings = verify.rotation_overdue(target, self.home)

        self.assertEqual(findings, [])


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


@unittest.skipUnless(have_sq(), "sq is not on PATH")
class GroupVerify(Plugin):
    """A group target reaches `verify` through the same dispatcher a credential does."""

    def setUp(self):
        super().setUp()
        self.schema = group_schema()
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

        for member in GROUP_MEMBERS:
            self.run_verb("apply", member)

        self.on_path()

    def verified(self, *names):
        return verify.run(list(names or ["signers"]), self.manifest, self.home)

    def messages(self, findings):
        return " | ".join(finding.message for finding in findings)

    def test_a_declared_group_with_nothing_materialized_is_a_problem(self):
        findings = self.verified()

        self.assertTrue(verify.failed(findings))
        self.assertIn("nothing was observed", self.messages(findings))

    def test_a_freshly_merged_group_verifies_clean(self):
        self.run_verb("apply", "signers")

        findings = self.verified()

        self.assertFalse(verify.failed(findings))


class Layout(unittest.TestCase):
    def test_a_closed_vault_hides_secret_metadata_from_verification(self):
        # Metadata checks walk both trees; the secret one is not there with the vault shut,
        # and that has to be a skip rather than a crash.
        from cryptid.home import Home

        home = Home(Path("/nonexistent"))

        with self.assertRaises(Refused):
            home.artifact("secret", "pgp", TARGET)

    def test_plugin_findings_rejects_malformed_entries_as_plugin_error(self):
        from cryptid import plugins

        target = manifest.Target("t", "credentials", "pgp", {"type": "pgp"})
        with self.assertRaises(plugins.PluginError):
            verify.plugin_findings(
                target, {"findings": [{"level": "bogus", "message": "x", "name": "n"}]}
            )
        with self.assertRaises(plugins.PluginError):
            verify.plugin_findings(target, {"findings": [{"level": "ok"}]})

    def test_rotation_overdue_warns_on_future_generation_timestamp(self):
        import tempfile
        from datetime import UTC, datetime, timedelta

        from cryptid.home import Home

        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            box = home.artifact("public", "pgp", "alice/primary")
            future = (datetime.now(UTC) + timedelta(days=5)).strftime(
                generations.TIMESTAMP
            )
            with generations.stage(box, written=future) as staged:
                (staged.path / "cert.asc").write_text("cert")
            target = manifest.Target(
                "alice/primary",
                "credentials",
                "pgp",
                {"type": "pgp", "policy": {"rotationCadence": "1y"}},
            )
            findings = verify.rotation_overdue(target, home)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].level, verify.Level.WARNING)
            self.assertIn("in the future", findings[0].message)

    def test_no_secret_outside_vault_checks_cross_type_output_secret_files(self):
        import tempfile

        from cryptid import plugins
        from cryptid.home import Home

        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            box = home.artifact("public", "ssh", "sealed-ssh")
            with generations.stage(box) as staged:
                (staged.path / "key").write_text("LEAKED SSH KEY")
            target = manifest.Target(
                "sealed-ssh",
                "outputs",
                "ssh",
                {"type": "ssh", "plugin": "age", "class": "public"},
            )
            with (
                patch.object(
                    plugins,
                    "call",
                    return_value={
                        "requires": [],
                        "facts": {"exists": True},
                        "findings": [],
                    },
                ),
                patch.object(
                    plugins,
                    "described",
                    side_effect=lambda kind, _home: {
                        "age": {"artifacts": {"secret": ["identity.txt"]}},
                        "ssh": {"artifacts": {"secret": ["key"]}},
                    }[kind],
                ),
            ):
                findings = verify.check(target, manifest.Manifest({}), home)
            self.assertTrue(
                any(
                    f.name == "secret-outside-vault" and f.level is verify.Level.PROBLEM
                    for f in findings
                )
            )


if __name__ == "__main__":
    unittest.main()
