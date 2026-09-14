import unittest

from cryptid.artifact import credential_artifact_name


class CredentialArtifactName(unittest.TestCase):
    def test_ordinary_credential_owns_its_artifacts(self):
        schema = {"credentials": {"alice/key": {"policy": {"maxExposure": "offline"}}}}

        self.assertEqual(
            credential_artifact_name(schema, "alice/key", "public"), "alice/key"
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
