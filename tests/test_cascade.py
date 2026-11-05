import unittest

from cryptid import cascade
from cryptid.manifest import Manifest


class Scheduling(unittest.TestCase):
    def test_landing_follows_a_side_qualified_software_source(self):
        manifest = Manifest(
            {
                "credentials": {"key": {"type": "ssh", "class": "secret"}},
                "landings": {
                    "key/token": {
                        "type": "ssh",
                        "credential": "key",
                        "recipe": "copy-to-card",
                    }
                },
            }
        )
        targets = tuple(manifest.resolve(name) for name in ("key/token", "key.private"))
        self.assertEqual(
            [target.name for target in cascade.scheduled(targets, manifest)],
            ["key.private", "key/token"],
        )

    def test_generated_child_follows_declared_keyset_producer(self):
        manifest = Manifest(
            {
                "credentials": {
                    name: {"type": "pgp"} for name in ("z-primary", "a-child")
                },
                "landings": {
                    "z-primary/token": {
                        "type": "pgp",
                        "credential": "z-primary",
                        "recipe": "generate-on-card",
                    },
                    "a-child/token": {
                        "type": "pgp",
                        "credential": "a-child",
                        "recipe": "generate-on-card",
                        "inputs": ["z-primary.public"],
                    },
                },
            }
        )
        targets = tuple(
            manifest.resolve(name) for name in ("a-child/token", "z-primary/token")
        )
        self.assertEqual(
            [target.name for target in cascade.scheduled(targets, manifest)],
            ["z-primary/token", "a-child/token"],
        )

    def test_public_artifact_cascades_to_derived_group_but_not_generative_output(self):
        manifest = Manifest(
            {
                "credentials": {"alice/key": {"type": "age", "config": {}}},
                "groups": {
                    "recipients": {
                        "materializedBy": "age",
                        "members": [{"name": "alice/key.public"}],
                    }
                },
                "outputs": {
                    "sealed": {
                        "type": "age",
                        "plugin": "age",
                        "config": {"recipients": "recipients"},
                    }
                },
            }
        )

        resolved = cascade.downstream((manifest.resolve("alice/key"),), manifest)

        self.assertEqual(
            [target.name for target in resolved], ["alice/key", "recipients"]
        )

    def test_a_card_generated_public_artifact_cascades_from_its_landing(self):
        manifest = Manifest(
            {
                "credentials": {"alice/key": {"type": "age", "config": {}}},
                "landings": {
                    "alice/key/token": {
                        "type": "age",
                        "credential": "alice/key",
                        "recipe": "generate-on-card",
                    }
                },
                "groups": {
                    "recipients": {
                        "materializedBy": "age",
                        "members": [{"name": "alice/key.public"}],
                    }
                },
            }
        )

        credential = cascade.downstream((manifest.resolve("alice/key"),), manifest)
        landing = cascade.downstream((manifest.resolve("alice/key/token"),), manifest)

        self.assertEqual([target.name for target in credential], ["alice/key"])
        self.assertEqual(
            [target.name for target in landing], ["alice/key/token", "recipients"]
        )

    def test_explicit_output_follows_its_artifact_producer(self):
        manifest = Manifest(
            {
                "credentials": {"alice/key": {"type": "age", "config": {}}},
                "outputs": {
                    "sealed": {
                        "type": "age",
                        "plugin": "age",
                        "config": {"material": "alice/key.private"},
                    }
                },
            }
        )
        targets = (manifest.resolve("sealed"), manifest.resolve("alice/key"))

        self.assertEqual(
            [target.name for target in cascade.scheduled(targets, manifest)],
            ["alice/key", "sealed"],
        )

    def test_group_follows_an_explicit_public_artifact_selector(self):
        manifest = Manifest(
            {
                "credentials": {"alice/key": {"type": "age", "config": {}}},
                "groups": {
                    "recipients": {
                        "materializedBy": "age",
                        "members": [{"name": "alice/key.public"}],
                    }
                },
            }
        )
        targets = (
            manifest.resolve("recipients"),
            manifest.resolve("alice/key.public"),
        )

        self.assertEqual(
            [target.name for target in cascade.scheduled(targets, manifest)],
            ["alice/key.public", "recipients"],
        )

    def test_a_group_follows_the_landing_that_produces_its_hardware_member(self):
        manifest = Manifest(
            {
                "credentials": {
                    "alice/key": {
                        "type": "ssh",
                        "policy": {"maxExposure": "hardware"},
                        "config": {},
                    }
                },
                "landings": {
                    "alice/key/token": {
                        "type": "ssh",
                        "credential": "alice/key",
                        "recipe": "generate-on-card",
                    }
                },
                "groups": {
                    "operators": {
                        "materializedBy": "ssh",
                        "members": [{"name": "alice/key"}],
                    }
                },
            }
        )
        targets = tuple(
            manifest.resolve(name)
            for name in ("alice/key", "operators", "alice/key/token")
        )

        ordered = cascade.scheduled(targets, manifest)

        self.assertEqual(
            [target.name for target in ordered],
            ["alice/key", "alice/key/token", "operators"],
        )

    def test_an_output_follows_each_declared_input_in_its_config(self):
        manifest = Manifest(
            {
                "credentials": {
                    "alice/key": {
                        "type": "age",
                        "policy": {"maxExposure": "offline"},
                        "config": {},
                    }
                },
                "groups": {
                    "recipients": {
                        "materializedBy": "age",
                        "members": [{"name": "alice/key"}],
                    }
                },
                "outputs": {
                    "sealed": {
                        "type": "age",
                        "plugin": "age",
                        "config": {
                            "material": "alice/key",
                            "recipients": "recipients",
                        },
                    }
                },
            }
        )
        targets = tuple(
            manifest.resolve(name) for name in ("sealed", "recipients", "alice/key")
        )

        ordered = cascade.scheduled(targets, manifest)

        self.assertEqual(
            [target.name for target in ordered],
            ["alice/key", "recipients", "sealed"],
        )

    def test_a_credential_follows_the_producer_of_its_certifier(self):
        manifest = Manifest(
            {
                "credentials": {
                    "alice/primary": {"type": "pgp", "config": {}},
                    "alice/subkey": {
                        "type": "pgp",
                        "config": {"certifiedBy": "alice/primary.private"},
                    },
                },
                "landings": {
                    "alice/primary/token": {
                        "type": "pgp",
                        "credential": "alice/primary",
                        "recipe": "generate-on-card",
                    }
                },
            }
        )
        targets = tuple(
            manifest.resolve(name)
            for name in (
                "alice/subkey",
                "alice/primary/token",
                "alice/primary",
            )
        )

        ordered = cascade.scheduled(targets, manifest)

        self.assertEqual(
            [target.name for target in ordered],
            ["alice/primary", "alice/primary/token", "alice/subkey"],
        )

    def test_device_materialization_and_landing_follow_device_secrets(self):
        manifest = Manifest(
            {
                "credentials": {
                    "alice/key": {
                        "type": "age",
                        "policy": {"maxExposure": "hardware"},
                        "config": {},
                    }
                },
                "deviceSecrets": {
                    "token.piv": {"type": "yubikey", "device": "token", "applet": "piv"}
                },
                "materializations": {
                    "token": {"materializedBy": "yubikey", "members": ["piv"]}
                },
                "landings": {
                    "alice/key/token": {
                        "type": "age",
                        "credential": "alice/key",
                        "device": "token",
                    }
                },
            }
        )
        targets = tuple(
            manifest.resolve(name)
            for name in ("alice/key/token", "token", "token.piv", "alice/key")
        )

        ordered = cascade.scheduled(targets, manifest)

        self.assertEqual(
            [target.name for target in ordered],
            ["token.piv", "alice/key", "alice/key/token", "token"],
        )


if __name__ == "__main__":
    unittest.main()
