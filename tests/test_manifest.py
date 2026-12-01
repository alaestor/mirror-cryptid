"""Reading the frozen manifest, and resolving a name against it.

The manifest under test is the real one where the check provides it: `checks.unit`
evaluates `tests/schema/valid/full.nix` with the same evaluator cryptid ships and hands
the result over, since Nix cannot run inside a build sandbox. The fallback keeps the file
runnable outside that check, and is the same shape by construction — a test that drifts
from what Nix emits would be worse than no test.
"""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptid import cli, manifest
from cryptid.home import Home

FALLBACK = {
    "schemaVersion": 1,
    "vault": {"provider": "age-tarball"},
    "identities": {"alice": {"meta": {"description": ""}}},
    "credentials": {
        "alice/primary": {
            "type": "pgp",
            "class": "secret",
            "purpose": "certification",
            "identity": "alice",
        }
    },
    "groups": {
        "signers": {"materializedBy": "pgp", "members": [{"name": "alice/primary"}]}
    },
    "deviceSecrets": {
        "yubikey-primary.openpgp": {
            "type": "yubikey",
            "class": "secret",
            "device": "yubikey-primary",
            "applet": "openpgp",
        }
    },
    "materializations": {
        "yubikey-primary": {
            "materializedBy": "yubikey",
            "members": ["openpgp"],
            "output": "yubikey-primary.env",
        }
    },
    "outputs": {
        "revoked-primary": {"type": "pgp", "mechanism": "pgp-revoke", "plugin": "pgp"}
    },
}


def evaluated() -> dict:
    provided = os.environ.get("CRYPTID_TEST_MANIFEST")
    return json.loads(Path(provided).read_text()) if provided else FALLBACK


class Resolution(unittest.TestCase):
    def setUp(self):
        self.manifest = manifest.Manifest(evaluated())

    def test_the_vault_provider_comes_from_the_schema(self):
        self.assertEqual(self.manifest.provider, "age-tarball")

    def test_a_credential_resolves_to_the_plugin_that_owns_it(self):
        target = self.manifest.resolve("alice/primary")

        self.assertEqual(target.kind, "credentials")
        self.assertEqual(target.type, "pgp")

    def test_credential_sides_are_separate_declared_artifacts(self):
        artifacts = self.manifest.data.get("artifacts")
        if artifacts is None:
            self.skipTest("the fallback manifest omits evaluated artifact declarations")

        private = self.manifest.resolve("alice/primary.private")
        public = self.manifest.resolve("alice/primary.public")

        self.assertEqual(
            (private.kind, private.attributes["class"]), ("artifacts", "secret")
        )
        self.assertEqual(
            (public.kind, public.attributes["class"]), ("artifacts", "public")
        )
        self.assertEqual(private.attributes["credential"], "alice/primary")
        self.assertEqual(public.attributes["credential"], "alice/primary")

    def test_an_evaluated_manifest_cannot_invent_an_undeclared_side(self):
        data = {
            **FALLBACK,
            "artifacts": {
                "alice/primary.public": {
                    "type": "pgp",
                    "credential": "alice/primary",
                    "side": "public",
                    "class": "public",
                }
            },
        }

        with self.assertRaises(manifest.SchemaError):
            manifest.Manifest(data).resolve("alice/primary.private")

    def test_a_group_resolves_through_its_derived_materializer(self):
        # A group never declares `type`; the manifest derives `materializedBy` from what
        # its members are made of, so core never walks members itself.
        target = self.manifest.resolve("signers")

        self.assertEqual(target.kind, "groups")
        self.assertEqual(target.type, "pgp")

    def test_a_device_secret_resolves_to_the_fixed_device_plugin(self):
        # Against the fallback shape, not `self.manifest`: no schema fixture provisions a
        # device yet (the plugin that would execute against it does not exist), so the
        # real evaluated manifest `checks.unit` substitutes in has none to resolve.
        target = manifest.Manifest(FALLBACK).resolve("yubikey-primary.openpgp")

        # There is exactly one device plugin, so unlike a credential's `type` this is a
        # literal rather than something drawn from an enum.
        self.assertEqual(target.kind, "deviceSecrets")
        self.assertEqual(target.type, "yubikey")

    def test_a_devices_materialization_resolves_through_its_derived_materializer(self):
        # Like a group's, a device's per-token file names no `type` of its own. See the
        # note above: exercised against the fallback shape, for the same reason.
        target = manifest.Manifest(FALLBACK).resolve("yubikey-primary")

        self.assertEqual(target.kind, "materializations")
        self.assertEqual(target.type, "yubikey")

    def test_an_output_resolves_to_its_transformed_artifacts_type(self):
        # `type` is for path derivation: the artifact the output transforms,
        # not the mechanism plugin that builds it.
        target = self.manifest.resolve("revoked-primary")

        self.assertEqual(target.kind, "outputs")
        self.assertEqual(target.type, "pgp")

    def test_an_output_dispatches_to_its_mechanisms_owning_plugin(self):
        # Not `mechanism` itself (`pgp-revoke`): the owning plugin's own executable
        # name, `plugin`, derived by the evaluator.
        target = self.manifest.resolve("revoked-primary")

        self.assertEqual(target.plugin, "pgp")

    def test_every_other_kind_dispatches_to_its_own_type(self):
        target = self.manifest.resolve("alice/primary")

        self.assertEqual(target.plugin, target.type)

    def test_an_undeclared_name_is_refused_without_a_suggestion(self):
        with self.assertRaises(manifest.SchemaError) as refusal:
            self.manifest.resolve("alice/primry")

        self.assertIn("not declared", str(refusal.exception))

    def test_multi_target_resolution_keeps_the_order_it_was_given(self):
        targets = self.manifest.resolve_all(["signers", "alice/primary"])

        self.assertEqual(
            [target.name for target in targets], ["signers", "alice/primary"]
        )

    def test_naming_one_target_twice_is_refused(self):
        with self.assertRaises(manifest.SchemaError):
            self.manifest.resolve_all(["alice/primary", "alice/primary"])

    def test_side_selectors_cannot_schedule_the_same_target_twice(self):
        data = {
            **self.manifest.data,
            "landings": {"alice/card": {"type": "pgp", "artifacts": {"public": {}}}},
        }
        model = manifest.Manifest(data)
        for names in (
            ["alice/primary", "alice/primary.private"],
            ["alice/primary.private", "alice/primary.public"],
            ["alice/card", "alice/card.public"],
        ):
            with (
                self.subTest(names=names),
                self.assertRaisesRegex(manifest.SchemaError, "named twice"),
            ):
                model.resolve_all(names)

    def test_naming_nothing_is_refused(self):
        with self.assertRaises(manifest.SchemaError):
            self.manifest.resolve_all([])

    def test_naming_an_identity_expands_to_every_credential_that_claims_it(self):
        # An identity is never a target itself: naming one fans out, uniformly for every
        # multi-target command.
        names = [target.name for target in self.manifest.resolve_all(["alice"])]

        self.assertTrue(names)
        for name in names:
            self.assertEqual(
                self.manifest.data["credentials"][name]["identity"], "alice"
            )

    def test_an_identity_naming_no_credential_is_refused(self):
        empty = manifest.Manifest(
            {
                "schemaVersion": 1,
                "vault": {"provider": "age-tarball"},
                "identities": {"bob": {"meta": {"description": ""}}},
                "credentials": {},
            }
        )

        with self.assertRaises(manifest.SchemaError) as refusal:
            empty.resolve_all(["bob"])

        self.assertIn("names no credential", str(refusal.exception))


class Evaluation(unittest.TestCase):
    """The evaluator is invoked, not reimplemented: what matters is what it is told."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

        self.home = Home(self.root / "home")
        self.home.create()
        self.home.schema_file.write_text("{ schemaVersion = 1; }")

        self.calls: list[list[str]] = []
        patcher = patch.dict(
            os.environ, {manifest.EVALUATOR: str(self.root / "eval.nix")}
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def answer(self, returncode=0, stdout=b"{}", stderr=b""):
        def run(argv, capture_output=False):
            self.calls.append(argv)
            return subprocess.CompletedProcess(argv, returncode, stdout, stderr)

        return patch("cryptid.manifest.subprocess.run", run)

    def test_the_schema_is_passed_by_path_and_never_read_by_core(self):
        with self.answer(stdout=json.dumps(FALLBACK).encode()):
            read = manifest.Manifest.read(self.home)

        argv = self.calls[0]
        self.assertEqual(argv[0], "nix-instantiate")
        self.assertIn("--argstr", argv)
        self.assertIn(str(self.home.schema_file.resolve()), argv)
        self.assertEqual(read.provider, "age-tarball")

    def test_cli_selects_an_external_schema_independently_of_home(self):
        explicit = self.root / "flake-output" / "system.nix"
        configured = self.root / "config" / "cryptid.nix"
        args = ["--home", str(self.home.root)]
        with (
            patch.dict(os.environ, {"CRYPTID_SCHEMA": str(configured)}),
            patch("cryptid.cli.run_plan", return_value=0) as plan,
        ):
            self.assertEqual(cli.main([*args, "plan", "alice/primary"]), 0)
            self.assertEqual(plan.call_args.args[0].schema_file, configured)
            self.assertEqual(
                cli.main([*args, "--schema", str(explicit), "plan", "alice/primary"]), 0
            )
            home = plan.call_args.args[0]
            self.assertEqual(home.schema_file, explicit)
            self.assertEqual(home.root, self.home.root)

    def test_a_refused_schema_surfaces_nix_own_words(self):
        with self.answer(
            returncode=1, stderr=b"error: the schema was refused:\n  - no"
        ):
            with self.assertRaises(manifest.SchemaError) as refusal:
                manifest.Manifest.read(self.home)

        self.assertIn("the schema was refused", str(refusal.exception))

    def test_a_missing_schema_is_refused_before_nix_is_asked(self):
        self.home.schema_file.unlink()

        with self.answer():
            with self.assertRaises(manifest.SchemaError):
                manifest.Manifest.read(self.home)

        self.assertEqual(self.calls, [])

    def test_an_unwrapped_cryptid_says_so_rather_than_guessing(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(manifest.SchemaError) as refusal:
                manifest.evaluate(self.home.schema_file)

        self.assertIn(manifest.EVALUATOR, str(refusal.exception))
