"""`path`: a target's one file, joined onto one generation.

No plugin runs here -- `path` never asks one, so the box under test is built by hand with
`generations.stage`, exactly the acceptance test `test_generations.py` already holds
cryptid to: a generation `mkdir`ed by a person reads back as cryptid's own.
"""

import shutil
import copy
import tempfile
import unittest
from pathlib import Path

from cryptid import generations, path
from cryptid.home import Home, Refused
from cryptid.manifest import Manifest

SCHEMA = {
    "credentials": {
        "alice/primary": {"type": "pgp", "class": "secret"},
        "alice/cert": {"type": "pgp", "class": "public"},
    },
    "outputs": {
        "revoke-primary": {
            "type": "pgp",
            "mechanism": "pgp-revoke",
            "plugin": "pgp",
            "class": "public",
        },
        "sealed": {
            "type": "age",
            "mechanism": "age-encrypt",
            "plugin": "age",
            "class": "secret",
        },
    },
    "landings": {
        "alice/primary/token1": {
            "type": "pgp",
            "credential": "alice/primary",
            "device": "token1",
            "artifacts": {"public": {"class": "public"}},
        },
        "alice/primary/yubikey1": {
            "type": "age",
            "credential": "alice/primary",
            "device": "yubikey1",
            "artifacts": {
                "secret": {"class": "secret"},
                "public": {"class": "public"},
            },
        },
    },
}


class Located(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Home(Path(directory.name))
        self.home.create()
        self.manifest = Manifest(SCHEMA)

    def open_vault(self):
        self.home.private.mkdir(exist_ok=True)

    def build(self, artifact_class, artifact_type, name, filename, written):
        self.open_vault() if artifact_class == "secret" else None
        box = self.home.prospective(artifact_class, artifact_type, name)
        with generations.stage(box, written=written) as staging:
            (staging.path / filename).write_text("material")
        return staging.generation

    def test_it_prints_the_newest_generations_one_file(self):
        self.build("public", "pgp", "alice/cert", "cert.pgp", "20250101T000000")
        newest = self.build(
            "public", "pgp", "alice/cert", "cert.pgp", "20250601T000000"
        )

        located = path.locate(self.home, self.manifest, "alice/cert")

        self.assertEqual(located.file, newest.path / "cert.pgp")
        self.assertEqual(located.generation, newest)
        self.assertEqual(located.artifact_class, "public")

    def test_a_named_generation_is_honored_over_the_newest(self):
        old = self.build("public", "pgp", "alice/cert", "cert.pgp", "20250101T000000")
        self.build("public", "pgp", "alice/cert", "cert.pgp", "20250601T000000")

        located = path.locate(self.home, self.manifest, "alice/cert", old.name)

        self.assertEqual(located.file, old.path / "cert.pgp")

    def test_generations_lists_newest_first(self):
        self.build("public", "pgp", "alice/cert", "cert.pgp", "20250101T000000")
        newer = self.build("public", "pgp", "alice/cert", "cert.pgp", "20250601T000000")

        _, _, found = path.generations_of(self.home, self.manifest, "alice/cert")

        self.assertEqual(found[-1], newer)

    def test_json_carries_path_generation_class_and_type(self):
        newest = self.build(
            "public", "pgp", "alice/cert", "cert.pgp", "20250101T000000"
        )

        located = path.locate(self.home, self.manifest, "alice/cert")

        self.assertEqual(
            located.as_dict(),
            {
                "path": str(newest.path / "cert.pgp"),
                "generation": newest.name,
                "class": "public",
                "type": "pgp",
            },
        )

    def test_a_secret_output_is_answerable_while_the_vault_is_open(self):
        newest = self.build("secret", "age", "sealed", "sealed.age", "20250101T000000")

        located = path.locate(self.home, self.manifest, "sealed")

        self.assertEqual(located.file, newest.path / "sealed.age")

    def test_a_never_applied_target_is_refused(self):
        with self.assertRaises(Refused) as refusal:
            path.locate(self.home, self.manifest, "alice/cert")

        self.assertIn("never been applied", str(refusal.exception))

    def test_an_unknown_generation_is_refused(self):
        self.build("public", "pgp", "alice/cert", "cert.pgp", "20250101T000000")

        with self.assertRaises(Refused) as refusal:
            path.locate(self.home, self.manifest, "alice/cert", "20200101T000000@99")

        self.assertIn("no generation named", str(refusal.exception))

    def test_a_secret_target_with_the_vault_shut_is_refused(self):
        # `build` opens the vault to write the fixture; shut it again before asking.
        self.build("secret", "pgp", "alice/primary", "primary.pgp", "20250101T000000")
        shutil.rmtree(self.home.private)

        with self.assertRaises(Refused) as refusal:
            path.locate(self.home, self.manifest, "alice/primary")

        self.assertIn("vault is not open", str(refusal.exception))

    def test_a_landings_own_recipe_bearing_name_has_no_class_and_is_refused(self):
        with self.assertRaises(Refused) as refusal:
            path.locate(self.home, self.manifest, "alice/primary/token1")

        self.assertIn(
            "choose an artifact side: 'alice/primary/token1.public'",
            str(refusal.exception),
        )

    def test_a_pgp_landings_public_side_resolves(self):
        newest = self.build(
            "public", "pgp", "alice/primary/token1", "landing.json", "20250101T000000"
        )

        located = path.locate(self.home, self.manifest, "alice/primary/token1.public")

        self.assertEqual(located.file, newest.path / "landing.json")
        self.assertEqual(located.artifact_class, "public")

    def test_an_age_landings_secret_side_resolves(self):
        newest = self.build(
            "secret", "age", "alice/primary/yubikey1", "secret.age", "20250101T000000"
        )

        located = path.locate(self.home, self.manifest, "alice/primary/yubikey1.secret")

        self.assertEqual(located.file, newest.path / "secret.age")
        self.assertEqual(located.artifact_class, "secret")

    def test_an_age_landings_public_side_resolves(self):
        newest = self.build(
            "public",
            "age",
            "alice/primary/yubikey1",
            "recipient.txt",
            "20250101T000000",
        )

        located = path.locate(self.home, self.manifest, "alice/primary/yubikey1.public")

        self.assertEqual(located.file, newest.path / "recipient.txt")
        self.assertEqual(located.artifact_class, "public")

    def test_declared_payload_addresses_multifile_artifacts_without_ignoring_json(self):
        for plugin, payload in (
            ("age", "sealed.age"),
            ("pgp", "revocation.pgp"),
            ("pgp", "certification.pgp"),
            ("ssh", "key.pub"),
            ("pgp", "landing.json"),
        ):
            with self.subTest(plugin=plugin, payload=payload):
                schema = {
                    "outputs": {
                        "result": {
                            "type": plugin,
                            "plugin": plugin,
                            "class": "public",
                            "payload": payload,
                        }
                    }
                }
                box = self.home.prospective("public", plugin, "result")
                with generations.stage(box) as staged:
                    (staged.path / payload).write_text("material")
                    (staged.path / "inputs.json").write_text("{}")
                located = path.locate(self.home, Manifest(schema), "result")
                self.assertEqual(located.file, staged.generation.path / payload)

    def test_missing_declared_payload_does_not_fall_back_to_a_sidecar(self):
        schema = copy.deepcopy(SCHEMA)
        schema["outputs"]["sealed"]["payload"] = "sealed.age"
        self.build("secret", "age", "sealed", "inputs.json", "20250101T000000")
        with self.assertRaisesRegex(Refused, "no regular primary payload"):
            path.locate(self.home, Manifest(schema), "sealed")

    def test_generated_credential_selectors_use_the_landing_history(self):
        for kind, payload in (
            ("age", "recipient.txt"),
            ("ssh", "key.pub"),
            ("pgp", "cert.pgp"),
        ):
            with self.subTest(kind=kind):
                name = f"{kind}/key"
                landing = f"{name}/token"
                declaration = {
                    "type": kind,
                    "class": "public",
                    "credential": name,
                    "payload": payload,
                }
                schema = Manifest(
                    {
                        "credentials": {name: {"type": kind, "class": "secret"}},
                        "artifacts": {f"{name}.public": declaration},
                        "landings": {
                            landing: {
                                "credential": name,
                                "recipe": "generate-on-card",
                                "artifacts": {
                                    "public": {"class": "public", "payload": payload}
                                },
                            }
                        },
                    }
                )
                old = self.build("public", kind, landing, payload, "20250101T000000")
                newest = self.build("public", kind, landing, payload, "20250601T000000")
                with self.assertRaisesRegex(Refused, rf"use '{name}\.public'"):
                    path.locate(self.home, schema, name)
                self.assertEqual(
                    path.locate(self.home, schema, f"{name}.public").file,
                    newest.path / payload,
                )
                self.assertEqual(
                    path.locate(self.home, schema, f"{name}.public", old.name).file,
                    old.path / payload,
                )
                self.assertEqual(
                    path.generations_of(self.home, schema, f"{name}.public")[2],
                    [old, newest],
                )

    def test_resolved_landing_names_keep_dots_in_device_names(self):
        schema = copy.deepcopy(SCHEMA)
        schema["landings"]["alice/primary/token.with.dots"] = schema["landings"].pop(
            "alice/primary/token1"
        )
        newest = self.build(
            "public",
            "pgp",
            "alice/primary/token.with.dots",
            "landing.json",
            "20250101T000000",
        )
        located = path.locate(
            self.home, Manifest(schema), "alice/primary/token.with.dots.public"
        )
        self.assertEqual(located.file, newest.path / "landing.json")


if __name__ == "__main__":
    unittest.main()
