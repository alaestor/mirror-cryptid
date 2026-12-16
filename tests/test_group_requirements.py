"""Group plans must budget the private operations their proof gates perform."""

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from cryptid import cli, manifest, plugin_age, plugin_ssh, plugins, session, vault
from cryptid.age import AgeTarball
from cryptid.home import Home
from cryptid.vault import PASSPHRASE_ENV
import test_plugin_age as age_fixture
import test_plugin_ssh as ssh_fixture


@unittest.skipUnless(
    shutil.which("age") and shutil.which("ssh-keygen"), "native tools unavailable"
)
class GroupRequirements(unittest.TestCase):
    def test_age_group_reads_one_cached_pin_for_members_on_the_same_device(self):
        schema = age_fixture.group_schema(gated=True)
        schema["landings"] = {}
        for member, slot in zip(age_fixture.GROUP_MEMBERS, ("82", "83"), strict=True):
            schema["credentials"][member]["policy"]["maxExposure"] = "hardware"
            schema["landings"][f"{member}/token"] = {
                "credential": member,
                "recipe": "generate-on-card",
                "device": "token",
                "serial": "12345678",
                "config": {
                    "type": "tag",
                    "slot": slot,
                    "pinPolicy": "always",
                    "touchPolicy": "always",
                },
            }
        delivered, descriptors = plugins.deliver({"pin:token.piv.pin": b"654321"})
        try:
            options = plugin_age.group.proof_options(
                {
                    "schema": schema,
                    "target": {"attributes": schema["groups"]["recipients"]},
                    "secrets": {name: os.dup(fd) for name, fd in delivered.items()},
                }
            )
        finally:
            for descriptor in descriptors:
                os.close(descriptor)
        self.assertEqual(
            options,
            {
                member: {"serial": "12345678", "pin": "654321"}
                for member in age_fixture.GROUP_MEMBERS
            },
        )

    def test_fido_group_counts_each_challenge_even_on_one_device(self):
        schema = ssh_fixture.group_schema(gated=True)
        schema["landings"] = {}
        for member in ssh_fixture.GROUP_MEMBERS:
            schema["landings"][f"{member}/token"] = {
                "credential": member,
                "device": "token",
                "recipe": "generate-on-card",
                "config": {"touchRequired": False},
            }
        request = {
            "schema": schema,
            "target": {"attributes": schema["groups"]["builders"]},
        }
        for count in range(3):
            for index, landing in enumerate(schema["landings"].values()):
                landing["config"]["touchRequired"] = index < count
            needs = plugin_ssh.group.group_requirements(request, proof=True)
            self.assertEqual(
                [
                    r["touch"]["member"]
                    for r in needs
                    if isinstance(r, dict) and "touch" in r
                ],
                list(ssh_fixture.GROUP_MEMBERS[:count]),
            )

    def test_core_requires_an_explicit_open_before_proving_a_group(self):
        for fixture, module, group in (
            (age_fixture, plugin_age, "recipients"),
            (ssh_fixture, plugin_ssh, "builders"),
        ):
            with (
                self.subTest(plugin=module.__name__),
                tempfile.TemporaryDirectory() as directory,
            ):
                home = Home(Path(directory))
                home.create()
                container = AgeTarball(home, prompt=lambda _: "test-passphrase")
                container.init("test-passphrase")
                container.open("test-passphrase")
                vault.record_lineage(home, container)
                schema = fixture.group_schema(gated=True)
                model = manifest.Manifest(schema)
                for member in fixture.GROUP_MEMBERS:
                    request = plugins.request(
                        "apply", model.resolve(member), model, home, {}
                    )
                    module.verbs.apply(json.loads(request))
                container.close()
                self.assertFalse(home.vault_is_open)
                binaries = fixture.install(home.root)
                with (
                    patch.dict(
                        os.environ,
                        {
                            "PATH": f"{binaries}:{os.environ['PATH']}",
                            PASSPHRASE_ENV: "test-passphrase",
                        },
                    ),
                    patch.object(cli.Manifest, "read", return_value=model),
                    patch.object(cli, "open_vault", return_value=container),
                    patch.object(cli, "refresh"),
                    redirect_stdout(io.StringIO()),
                ):
                    with self.assertRaisesRegex(session.Refused, "vault open first"):
                        cli.run_apply(home, [group], assume_yes=True)
                    self.assertFalse(home.vault_is_open)
                    container.open("test-passphrase")
                    vault.record_lineage(home, container)
                    self.assertEqual(cli.run_apply(home, [group], assume_yes=True), 0)
                    self.assertTrue(container.status().is_open)
                    self.assertEqual(
                        plugins.prove(model.resolve(group), model, home).result,
                        "proved",
                    )

    def test_promised_hardware_members_budget_private_and_touch_operations(self):
        for fixture, module, group, config, recipe in (
            (
                age_fixture,
                plugin_age,
                "recipients",
                {
                    "type": "tag",
                    "slot": "82",
                    "pinPolicy": "once",
                    "touchPolicy": "always",
                },
                "generate-on-card",
            ),
            (
                ssh_fixture,
                plugin_ssh,
                "builders",
                {"touchRequired": True},
                "generate-on-card",
            ),
        ):
            with (
                self.subTest(plugin=module.__name__),
                tempfile.TemporaryDirectory() as directory,
            ):
                schema = fixture.group_schema(gated=True)
                member = fixture.GROUP_MEMBERS[0]
                schema["credentials"][member]["policy"]["maxExposure"] = "hardware"
                schema["landings"] = {
                    f"{member}/token": {
                        "credential": member,
                        "type": "age" if module is plugin_age else "ssh",
                        "device": "token",
                        "serial": "12345678",
                        "recipe": recipe,
                        "config": config,
                        "artifacts": {"public": {}, "secret": {}},
                    }
                }
                home = Home(Path(directory))
                home.create()
                model = manifest.Manifest(schema)
                request = json.loads(
                    plugins.request(
                        "plan",
                        model.resolve(group),
                        model,
                        home,
                        {},
                        promised=fixture.GROUP_MEMBERS,
                    )
                )
                requirements = module.verbs.plan(request)["requires"]
                self.assertIn("vault-unlocked", requirements)
                self.assertIn({"card-present": "token"}, requirements)
                self.assertEqual(
                    [
                        r["touch"]["member"]
                        for r in requirements
                        if isinstance(r, dict) and "touch" in r
                    ],
                    [member],
                )
                if module is plugin_age:
                    self.assertIn({"pin": "token.piv.pin"}, requirements)

    def test_plain_secret_destinations_need_unlock_without_a_proof_recipe(self):
        for fixture, module, group in (
            (age_fixture, plugin_age, "recipients"),
            (ssh_fixture, plugin_ssh, "builders"),
        ):
            with (
                self.subTest(plugin=module.__name__),
                tempfile.TemporaryDirectory() as directory,
            ):
                schema = fixture.group_schema()
                schema["groups"][group]["class"] = "secret"
                model = manifest.Manifest(schema)
                home = Home(Path(directory))
                home.create()
                request = json.loads(
                    plugins.request(
                        "plan",
                        model.resolve(group),
                        model,
                        home,
                        {},
                        promised=fixture.GROUP_MEMBERS,
                    )
                )
                self.assertEqual(
                    module.verbs.plan(request)["requires"], ["vault-unlocked"]
                )
