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

from cryptid import manifest
from cryptid.home import Home

FALLBACK = {
    "schemaVersion": 1,
    "vault": {"provider": "age-tarball"},
    "credentials": {
        "alice/primary": {"type": "pgp", "class": "secret", "purpose": "certification"}
    },
    "groups": {"signers": {"type": "pgp", "members": ["alice/primary"]}},
    "outputs": {"paper-primary": {"type": "pgp", "mechanism": "paperkey"}},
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

    def test_a_group_and_an_output_resolve_to_a_plugin_too(self):
        # Neither declares a `type`; the manifest derives the owning plugin from what they
        # are made of, so core never walks members or inputs itself.
        self.assertEqual(self.manifest.resolve("signers").type, "pgp")
        self.assertEqual(self.manifest.resolve("paper-primary").type, "pgp")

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

    def test_naming_nothing_is_refused(self):
        with self.assertRaises(manifest.SchemaError):
            self.manifest.resolve_all([])


class Evaluation(unittest.TestCase):
    """The evaluator is invoked, not reimplemented: what matters is what it is told."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

        self.home = Home(self.root / "home")
        self.home.create()
        (self.home.schema / manifest.SCHEMA).write_text("{ schemaVersion = 1; }")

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
        self.assertIn(str((self.home.schema / manifest.SCHEMA).resolve()), argv)
        self.assertEqual(read.provider, "age-tarball")

    def test_a_refused_schema_surfaces_nix_own_words(self):
        with self.answer(
            returncode=1, stderr=b"error: the schema was refused:\n  - no"
        ):
            with self.assertRaises(manifest.SchemaError) as refusal:
                manifest.Manifest.read(self.home)

        self.assertIn("the schema was refused", str(refusal.exception))

    def test_a_missing_schema_is_refused_before_nix_is_asked(self):
        (self.home.schema / manifest.SCHEMA).unlink()

        with self.answer():
            with self.assertRaises(manifest.SchemaError):
                manifest.Manifest.read(self.home)

        self.assertEqual(self.calls, [])

    def test_an_unwrapped_cryptid_says_so_rather_than_guessing(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(manifest.SchemaError) as refusal:
                manifest.evaluate(self.home.schema / manifest.SCHEMA)

        self.assertIn(manifest.EVALUATOR, str(refusal.exception))
