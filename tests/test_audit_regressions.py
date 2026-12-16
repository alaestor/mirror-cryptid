"""Regressions for the safety boundaries identified in the repository audit."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptid import generations
from cryptid.home import Home
from cryptid.plugin_pgp import credential, mint


def publish(home, side, kind, name, files):
    with generations.stage(
        home.artifact(side, kind, name), written="20260101T000000"
    ) as staged:
        for filename, content in files.items():
            (staged.path / filename).write_text(content)
    return staged.generation


class SecretScratch(unittest.TestCase):
    def test_subkey_intermediates_stay_in_vault_and_cleanup_on_interruption(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            home.private.mkdir(mode=0o700)
            publish(home, "secret", "pgp", "primary", {"key.pgp": "placeholder"})
            scratch_paths = []
            build = mint.mint_subkey

            def interrupted(tool_home, primary, key, certificate, attributes):
                commands = build(tool_home, primary, key, certificate, attributes)
                complete = Path(commands[0][commands[0].index("--output") + 1])
                keyring = Path(commands[1][-3])
                for path in (tool_home, complete, keyring, key):
                    self.assertTrue(path.is_relative_to(home.private), path)
                scratch_paths.append(tool_home.parent)
                raise KeyboardInterrupt

            with (
                patch.object(credential.scope, "gate"),
                patch.object(credential.mint, "mint_subkey", side_effect=interrupted),
                patch.object(
                    credential.tool, "run", side_effect=AssertionError("native call")
                ),
            ):
                # Keep the real command builder available inside the interceptor.
                with self.assertRaises(KeyboardInterrupt):
                    credential.apply_credential(
                        home,
                        {"name": "subkey"},
                        {
                            "certifiedBy": "primary.private",
                            "purpose": "encryption",
                            "algorithm": "ed25519",
                        },
                        {},
                    )
            self.assertTrue(scratch_paths)
            self.assertTrue(all(not path.exists() for path in scratch_paths))


class OutputFreshness(unittest.TestCase):
    def test_identity_legacy_records_and_payload_damage_invalidate_each_mechanism(self):
        import copy
        import json
        from cryptid.plugin_age import mechanism
        from cryptid.plugin_pgp import certify, revoke

        for kind, module, payload in (
            ("age", mechanism, "sealed.age"),
            ("pgp", revoke, "revocation.pgp"),
            ("pgp", certify, "certification.pgp"),
        ):
            with (
                self.subTest(module=module.__name__),
                tempfile.TemporaryDirectory() as directory,
            ):
                home = Home(Path(directory))
                home.create()
                home.private.mkdir(mode=0o700)
                credential = {
                    "type": kind,
                    "class": "secret",
                    "purpose": "certification",
                    "config": {"userids": ["Alice <alice@example.org>"]},
                }
                schema = {
                    "credentials": {name: copy.deepcopy(credential) for name in "abcd"}
                }
                for name in "abcd":
                    publish(
                        home,
                        "secret",
                        kind,
                        name,
                        {"key.pgp" if kind == "pgp" else "identity.txt": name},
                    )
                    publish(
                        home,
                        "public",
                        kind,
                        name,
                        {"cert.pgp" if kind == "pgp" else "recipient.txt": name},
                    )
                config = {"material": "a.private"}
                if module is mechanism:
                    config["recipients"] = "c.public"
                elif module is certify:
                    config = {"material": "a.public", "certifier": "c.private"}
                attributes = {"class": "public", "type": kind, "config": config}
                schema["outputs"] = {"output": attributes}
                request = {
                    "home": {"root": str(home.root)},
                    "schema": schema,
                    "target": {
                        "name": "output",
                        "kind": "outputs",
                        "type": kind,
                        "attributes": attributes,
                    },
                }
                if module is mechanism:
                    wanted = module._current_inputs(home, schema, config)
                    plan, apply, probe = (
                        module.mechanism_plan,
                        module.mechanism_apply,
                        module.mechanism_probe,
                    )
                else:
                    wanted = (
                        module._wanted(
                            home, config, credential["config"]["userids"], schema
                        )
                        if module is certify
                        else module._wanted(home, config)
                    )
                    plan, apply, probe = module.plan, module.apply, module.probe
                output = publish(
                    home,
                    "public",
                    kind,
                    "output",
                    {payload: "output", "inputs.json": json.dumps(wanted)},
                )
                self.assertEqual(plan(request)["actions"], [])
                self.assertEqual(apply(request)["actions"], [])
                self.assertTrue(probe(request)["facts"]["exists"])

                def assert_rebuild():
                    self.assertTrue(plan(request)["actions"])
                    self.assertNotEqual(probe(request)["findings"][0]["level"], "ok")
                    with patch.object(
                        module.tool, "run", side_effect=RuntimeError("rebuild")
                    ):
                        with self.assertRaisesRegex(RuntimeError, "rebuild"):
                            apply(request)

                original = config["material"]
                config["material"] = original.replace("a.", "b.")
                assert_rebuild()
                config["material"] = original
                for role in ("recipients", "certifier"):
                    if role in config:
                        original_role = config[role]
                        config[role] = original_role.replace("c.", "d.")
                        assert_rebuild()
                        config[role] = original_role
                if module is certify:
                    schema["credentials"]["a"]["config"]["userids"] = ["Changed"]
                    assert_rebuild()
                    schema["credentials"]["a"]["config"]["userids"] = credential[
                        "config"
                    ]["userids"]
                (output.path / "inputs.json").write_text(
                    json.dumps({"material": wanted["material"]})
                )
                assert_rebuild()
                (output.path / "inputs.json").write_text(json.dumps(wanted))
                (output.path / payload).unlink()
                self.assertFalse(probe(request)["facts"]["exists"])
                assert_rebuild()
                (output.path / payload).mkdir()
                self.assertFalse(probe(request)["facts"]["exists"])
                assert_rebuild()


class CanonicalLocations(unittest.TestCase):
    def test_device_paths_and_metadata_use_the_plugin_storage_for_both_applets(self):
        from cryptid import path, verify
        from cryptid.manifest import Manifest

        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            home.private.mkdir(mode=0o700)
            for applet in ("piv", "openpgp"):
                name = f"token.{applet}"
                model = Manifest(
                    {
                        "deviceSecrets": {
                            name: {
                                "class": "secret",
                                "type": "yubikey",
                                "device": "token",
                                "applet": applet,
                                "payload": "secrets.env",
                            }
                        }
                    }
                )
                stored = publish(
                    home,
                    "secret",
                    "yubikey",
                    f"token/{applet}",
                    {"secrets.env": "placeholder", "retries.json": "{}"},
                )
                self.assertEqual(
                    path.locate(home, model, name).file, stored.path / "secrets.env"
                )
                self.assertEqual(
                    path.locate(home, model, name, stored.name).file,
                    stored.path / "secrets.env",
                )
                self.assertEqual(path.generations_of(home, model, name)[2], [stored])
                (stored.path / "metadata").write_text("broken")
                self.assertEqual(
                    len(
                        verify.metadata_findings(model.resolve(name), home, model.data)
                    ),
                    1,
                )

    def test_side_selectors_and_generated_producers_find_the_same_damaged_metadata(
        self,
    ):
        from cryptid import verify
        from cryptid.manifest import Manifest

        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            for generated in (False, True):
                schema = {"credentials": {"a": {"type": "age", "class": "secret"}}}
                if generated:
                    schema["landings"] = {
                        "a/token": {
                            "type": "age",
                            "credential": "a",
                            "recipe": "generate-on-card",
                            "artifacts": {"public": {}},
                        }
                    }
                owner = "a/token" if generated else "a"
                stored = publish(
                    home, "public", "age", owner, {"recipient.txt": "placeholder"}
                )
                (stored.path / "metadata").write_text("broken")
                model = Manifest(schema)
                for selector in ("a", "a.public"):
                    findings = verify.metadata_findings(
                        model.resolve(selector), home, schema
                    )
                    self.assertEqual(len(findings), 1)
                    self.assertEqual(findings[0].name, "metadata-unreadable")


class PromisedGroupChanges(unittest.TestCase):
    def test_populated_group_budgets_proof_before_upstream_changes(self):
        import os
        from cryptid.plugin_age import group

        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            home.private.mkdir(mode=0o700)
            schema = {
                "credentials": {
                    "card": {
                        "type": "age",
                        "purpose": "encryption",
                        "class": "secret",
                        "policy": {"maxExposure": "hardware"},
                        "config": {"algorithm": "x25519"},
                    }
                },
                "landings": {
                    "card/token": {
                        "credential": "card",
                        "device": "token",
                        "serial": "12345678",
                        "recipe": "generate-on-card",
                        "artifacts": {"public": {}, "secret": {}},
                        "config": {
                            "type": "tag",
                            "slot": "82",
                            "pinPolicy": "once",
                            "touchPolicy": "always",
                        },
                    }
                },
            }
            member = "card.public"
            publish(home, "public", "age", "card/token", {"recipient.txt": "old"})
            publish(
                home,
                "public",
                "age",
                "recipients",
                {"recipients.txt": group.merged_text([member], ["old"])},
            )
            request = {
                "home": {"root": str(home.root)},
                "schema": schema,
                "target": {
                    "name": "recipients",
                    "attributes": {
                        "class": "public",
                        "members": [{"name": member}],
                        "recipe": "mutually-encryptable",
                        "output": "recipients.txt",
                    },
                },
            }
            self.assertEqual(group.group_plan(request)["actions"], [])
            request["promised"] = [member]
            plan = group.group_plan(request)
            self.assertTrue(plan["actions"])
            self.assertIn({"pin": "token.piv.pin"}, plan["requires"])
            self.assertEqual(
                [
                    r["touch"]["member"]
                    for r in plan["requires"]
                    if isinstance(r, dict) and "touch" in r
                ],
                [member],
            )
            publish(home, "public", "age", "card/token", {"recipient.txt": "new"})
            reader, writer = os.pipe()
            os.write(writer, b"654321")
            os.close(writer)
            request["secrets"] = {"pin:token.piv.pin": reader}
            with patch.object(
                group.roundtrip, "round_trip_group", return_value=(True, "proved")
            ) as proof:
                self.assertTrue(group.group_apply(request)["actions"])
                self.assertEqual(
                    proof.call_args.kwargs["hardware"][member]["pin"], "654321"
                )


class ConfiguredMetadataDiagnostic(unittest.TestCase):
    def test_evaluated_severity_controls_the_finding_from_a_damaged_record(self):
        import json
        import os
        from cryptid import verify
        from cryptid.manifest import Manifest

        provided = os.environ.get("CRYPTID_TEST_DIAGNOSTIC_MANIFEST")
        if not provided:
            self.skipTest(
                "the Nix unit check supplies the evaluated diagnostic fixture"
            )
        model = Manifest(json.loads(Path(provided).read_text()))
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            stored = publish(
                home, "public", "age", "a", {"recipient.txt": "placeholder"}
            )
            (stored.path / "metadata").write_text("broken")
            with patch.object(
                verify.plugins, "call", return_value={"facts": {"exists": True}}
            ):
                findings = verify.run(["a.public"], model, home)
            [finding] = [
                item for item in findings if item.name == "metadata-unreadable"
            ]
            self.assertEqual(finding.level, verify.Level.WARNING)
