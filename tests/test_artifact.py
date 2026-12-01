import unittest
from pathlib import Path

from cryptid.artifact import credential_artifact_name
from cryptid.home import Home
from cryptid.plugin_age import mechanism


class CredentialArtifactName(unittest.TestCase):
    def test_ordinary_credential_owns_its_artifacts(self):
        schema = {"credentials": {"alice/key": {"policy": {"maxExposure": "offline"}}}}

        self.assertEqual(
            credential_artifact_name(schema, "alice/key", "public"), "alice/key"
        )

    def test_a_resolved_credential_name_keeps_its_literal_suffix(self):
        name = "alice/key.public"
        schema = {"credentials": {name: {"type": "age"}}}

        self.assertEqual(credential_artifact_name(schema, name, "public"), name)
        self.assertEqual(
            mechanism._prospective(Home(Path("/unused")), schema, f"{name}.public"),
            Path(f"/unused/public/age/{name}"),
        )

    def test_hardware_credential_artifacts_are_owned_by_its_landing(self):
        schema = {
            "credentials": {"alice/key": {"policy": {"maxExposure": "hardware"}}},
            "landings": {
                "alice/key/token": {
                    "credential": "alice/key",
                    "recipe": "generate-on-card",
                    "artifacts": {
                        "public": {"class": "public"},
                        "secret": {"class": "secret"},
                    },
                }
            },
        }

        self.assertEqual(
            credential_artifact_name(schema, "alice/key", "public"),
            "alice/key/token",
        )
        self.assertEqual(
            credential_artifact_name(schema, "alice/key", "secret"),
            "alice/key/token",
        )

    def test_unlanded_hardware_credential_stays_unresolved(self):
        schema = {"credentials": {"alice/key": {"policy": {"maxExposure": "hardware"}}}}

        self.assertEqual(
            credential_artifact_name(schema, "alice/key", "public"), "alice/key"
        )

    def test_generated_landing_does_not_imply_an_unpublished_secret_side(self):
        schema = {
            "credentials": {"alice/key": {}},
            "landings": {
                "alice/key/token": {
                    "credential": "alice/key",
                    "recipe": "generate-on-card",
                    "artifacts": {"public": {"class": "public"}},
                }
            },
        }

        with self.assertRaisesRegex(ValueError, "has no secret artifact"):
            credential_artifact_name(schema, "alice/key", "secret")

    def test_age_public_artifact_resolves_to_its_generating_landing(self):
        schema = {
            "credentials": {"alice/key": {"type": "age"}},
            "landings": {
                "alice/key/token": {
                    "credential": "alice/key",
                    "recipe": "generate-on-card",
                    "artifacts": {"public": {"class": "public"}},
                }
            },
        }

        self.assertEqual(
            mechanism._prospective(Home(Path("/unused")), schema, "alice/key.public"),
            Path("/unused/public/age/alice/key/token"),
        )
