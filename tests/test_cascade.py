import unittest

from cryptid import cascade
from cryptid.manifest import Manifest


class Scheduling(unittest.TestCase):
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
