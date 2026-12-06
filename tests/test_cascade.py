import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptid import cascade, generations, roles, plugins
from cryptid.home import Home
from cryptid.manifest import Manifest, SchemaError
from cryptid.plugin_age.verbs import describe as describe_age
from cryptid.plugin_ssh.verbs import describe as describe_ssh


class Scheduling(unittest.TestCase):
    def setUp(self):
        self.home = Home(Path(self.enterContext(TemporaryDirectory())))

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
            [target.name for target in cascade.scheduled(targets, manifest, self.home)],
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
            [target.name for target in cascade.scheduled(targets, manifest, self.home)],
            ["z-primary/token", "a-child/token"],
        )

    def test_cascade_follows_groups_and_derived_outputs_but_not_generative_outputs(
        self,
    ):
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
                        "derived": True,
                        "inputs": ["recipients"],
                    },
                    "outer": {
                        "type": "age",
                        "plugin": "age",
                        "derived": True,
                        "inputs": ["sealed"],
                    },
                    "revoked": {
                        "type": "pgp",
                        "plugin": "pgp",
                        "derived": False,
                        "inputs": ["alice/key.private"],
                    },
                },
            }
        )

        resolved = cascade.downstream(
            (manifest.resolve("alice/key"),), manifest, self.home
        )

        self.assertEqual(
            [target.name for target in resolved],
            ["alice/key", "recipients", "sealed", "outer"],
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

        credential = cascade.downstream(
            (manifest.resolve("alice/key"),), manifest, self.home
        )
        landing = cascade.downstream(
            (manifest.resolve("alice/key/token"),), manifest, self.home
        )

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
                        "inputs": ["alice/key.private"],
                        "config": {"nested": {"material": ["alice/key.private"]}},
                    }
                },
            }
        )
        targets = (manifest.resolve("sealed"), manifest.resolve("alice/key"))

        self.assertEqual(
            [target.name for target in cascade.scheduled(targets, manifest, self.home)],
            ["alice/key", "sealed"],
        )

    def test_changed_applet_cascades_its_own_pin_file(self):
        manifest = Manifest(
            {
                "deviceSecrets": {
                    f"daily.{applet}": {
                        "class": "secret",
                        "type": "yubikey",
                        "device": "daily",
                        "applet": applet,
                    }
                    for applet in ("openpgp", "piv")
                },
                "materializations": {
                    "daily": {
                        "materializedBy": "yubikey",
                        "members": ["openpgp", "piv"],
                    },
                    "backup": {"materializedBy": "yubikey", "members": ["piv"]},
                },
            }
        )
        self.home.private.mkdir()
        piv = manifest.resolve("daily.piv")
        openpgp = manifest.resolve("daily.openpgp")
        self.assertEqual(cascade.downstream((piv,), manifest, self.home), (piv,))
        both = cascade.downstream((piv, openpgp), manifest, self.home)
        self.assertEqual(
            [target.name for target in both], ["daily.piv", "daily.openpgp", "daily"]
        )

        path = self.home.artifact("secret", "yubikey", "daily/openpgp")
        with generations.stage(path) as staged:
            (staged.path / roles.FILE).write_text("user=123456\n")
            staged.commit()

        resolved = cascade.downstream((piv,), manifest, self.home)
        self.assertEqual([target.name for target in resolved], ["daily.piv", "daily"])
        self.assertEqual(
            cascade.scheduled(tuple(reversed(resolved)), manifest, self.home), resolved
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
            [target.name for target in cascade.scheduled(targets, manifest, self.home)],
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

        ordered = cascade.scheduled(targets, manifest, self.home)

        self.assertEqual(
            [target.name for target in ordered],
            ["alice/key", "alice/key/token", "operators"],
        )

    def test_an_output_follows_each_declared_input(self):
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
                        "inputs": ["alice/key.private", "recipients"],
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

        ordered = cascade.scheduled(targets, manifest, self.home)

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
                        "inputs": ["alice/primary.private"],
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

        ordered = cascade.scheduled(targets, manifest, self.home)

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

        with patch.object(plugins, "described", return_value=describe_age({})):
            ordered = cascade.scheduled(targets, manifest, self.home)

        names = [target.name for target in ordered]
        self.assertLess(names.index("token.piv"), names.index("token"))
        self.assertLess(names.index("token.piv"), names.index("alice/key/token"))
        self.assertLess(names.index("alice/key"), names.index("alice/key/token"))

    def test_a_ready_landing_stays_with_provisioning_for_its_own_physical_applet(self):
        declaration = Manifest(
            {
                "devices": {"token": {"serial": "000123"}, "alias": {"serial": "123"}},
                "deviceSecrets": {
                    "token.piv": {
                        "type": "yubikey",
                        "device": "token",
                        "applet": "piv",
                    },
                    "token.fido2": {
                        "type": "yubikey",
                        "device": "token",
                        "applet": "fido2",
                    },
                },
                "landings": {
                    "ca/alias": {
                        "type": "ssh",
                        "credential": "ca",
                        "device": "alias",
                        "recipe": "copy-to-piv",
                    },
                    "login/token": {
                        "type": "ssh",
                        "credential": "login",
                        "device": "token",
                        "recipe": "generate-on-card",
                    },
                },
            }
        )
        names = ("ca/alias", "token.fido2", "token.piv", "login/token")
        targets = tuple(declaration.resolve(name) for name in names)

        with patch.object(plugins, "described", return_value=describe_ssh({})):
            ordered = cascade.scheduled(targets, declaration, self.home)

        self.assertEqual(
            [target.name for target in ordered],
            ["token.piv", "ca/alias", "token.fido2", "login/token"],
        )

    def test_a_cycle_is_refused_without_dispatching_its_members(self):
        declaration = Manifest(
            {
                "groups": {
                    "left": {"materializedBy": "ssh", "members": [{"name": "right"}]},
                    "right": {"materializedBy": "ssh", "members": [{"name": "left"}]},
                }
            }
        )
        targets = tuple(declaration.resolve(name) for name in ("left", "right"))

        with self.assertRaisesRegex(SchemaError, "dependency cycle: left, right"):
            cascade.scheduled(targets, declaration, self.home)

    def test_copy_to_card_landing_does_not_cascade_to_public_consumers(self):
        manifest = Manifest(
            {
                "credentials": {"alice/key": {"type": "pgp", "config": {}}},
                "landings": {
                    "alice/key/yk1": {
                        "type": "pgp",
                        "credential": "alice/key",
                        "recipe": "copy-to-card",
                    }
                },
                "groups": {
                    "signers": {
                        "materializedBy": "pgp",
                        "members": [{"name": "alice/key.public"}],
                    }
                },
            }
        )
        landing = manifest.resolve("alice/key/yk1")
        self.assertEqual(cascade.produced(landing, manifest), {"alice/key/yk1"})
        closed = cascade.downstream((landing,), manifest, self.home)
        self.assertEqual([t.name for t in closed], ["alice/key/yk1"])


if __name__ == "__main__":
    unittest.main()
