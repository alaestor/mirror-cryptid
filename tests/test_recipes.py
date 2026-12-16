"""Execute public recipes with ordinary tools and refuse hidden device observations."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptid import (
    generations,
    manifest,
    path,
    plugin_age,
    plugin_pgp,
    plugin_ssh,
    plugins,
    roles,
)
from cryptid.home import Home
from cryptid.manual import Step
from test_plugin_age import landing_schema as age_landing
from test_plugin_pgp import landing_schema as pgp_landing
from test_plugin_ssh import landing_schema as ssh_landing


class Recipes(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="recipe space.")
        self.addCleanup(directory.cleanup)
        self.home = Home(Path(directory.name) / "home")
        self.home.create()
        self.home.private.mkdir(exist_ok=True)

    def request(self, schema, name):
        model = manifest.Manifest(schema)
        return json.loads(
            plugins.request("recipe", model.resolve(name), model, self.home, {})
        )

    def execute(self, answer):
        commands = [
            command for step in answer["steps"] for command in Step.parse(step).commands
        ]
        result = subprocess.run(
            ["sh", "-eu", "-c", "\n".join(command.render() for command in commands)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return commands

    def restrict_path(self):
        binaries = self.home.root / "native-bin"
        binaries.mkdir()
        for name in (
            "sh",
            "ln",
            "mkdir",
            "mktemp",
            "cat",
            "cp",
            "rm",
            "openssl",
            "sq",
            "age",
            "age-keygen",
            "age-plugin-yubikey",
            "ssh-keygen",
            "fido2-token",
            "gpg",
            "gpgconf",
            "gpg-agent",
        ):
            executable = shutil.which(name)
            self.assertIsNotNone(executable, f"native test lane is missing {name}")
            (binaries / name).symlink_to(executable)
        environment = patch.dict(os.environ, {"PATH": str(binaries)})
        environment.start()
        self.addCleanup(environment.stop)
        self.assertIsNone(shutil.which("cryptid"))

    def test_pgp_manual_barrier_tracks_joint_decryption_policy(self):
        schema = pgp_landing()
        sibling = schema["landings"]["alice/card-decrypt/yubikey-primary"]["config"]
        for policy, needs_dec in (("Cached", False), ("Fixed", True)):
            with self.subTest(policy=policy):
                sibling.update(touchPolicy=policy, allowIrreversible=True)
                answer = plugin_pgp.verbs.VERBS["recipe"](
                    self.request(schema, "alice/primary/yubikey-primary")
                )
                inspection, _, barrier = answer["steps"][-3:]
                self.assertIn(
                    ["oct", "status", "--card", "CARD-ID"],
                    [command["argv"] for command in inspection["commands"]],
                )
                self.assertIn("oct pubkey", inspection["body"])
                self.assertNotIn("oct pubkey", barrier["body"])
                self.assertIn("(SIG)", barrier["body"])
                self.assertEqual("(DEC)" in barrier["body"], needs_dec)

    def test_hardware_recipes_do_not_observe_devices_or_run_producers(self):
        for module, schema in (
            (plugin_age, age_landing()),
            (plugin_pgp, pgp_landing()),
            (plugin_ssh, ssh_landing()),
        ):
            with (
                self.subTest(plugin=module.__name__),
                patch.object(
                    module.tool,
                    "run",
                    side_effect=AssertionError("no native execution during explain"),
                ),
            ):
                for name in schema["landings"]:
                    answer = module.verbs.VERBS["recipe"](self.request(schema, name))
                    self.assertTrue(answer["steps"])
                    if module is plugin_pgp and len(answer["steps"]) > 1:
                        inspection, mutation, barrier = answer["steps"][-3:]
                        self.assertEqual(len(mutation["commands"]), 1)
                        self.assertFalse(barrier.get("commands"))
                        self.assertTrue(inspection["commands"])
                        for step in answer["steps"]:
                            for command in step.get("commands", []):
                                self.assertNotIn("touch", command["argv"])

        with patch.object(
            plugin_ssh.landing.binding,
            "resolve",
            side_effect=AssertionError("no inventory during explain"),
        ):
            schema = ssh_landing()
            plugin_ssh.verbs.VERBS["recipe"](
                self.request(schema, next(iter(schema["landings"])))
            )

    def test_native_signing_proof_rejects_an_unrelated_public_key(self):
        handle = self.home.private / "handle"
        other = self.home.private / "other"
        for key in (handle, other):
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                check=True,
                capture_output=True,
            )
        from cryptid.plugin_ssh.recipe import signing_proof

        proof = signing_proof(handle, Path(str(handle) + ".pub"), self.home.private)
        self.execute({"steps": [proof.emit()]})
        mismatch = signing_proof(handle, Path(str(other) + ".pub"), self.home.private)
        script = "\n".join(command.render() for command in mismatch.commands)
        result = subprocess.run(
            ["sh", "-eu", "-c", script], capture_output=True, timeout=10
        )
        self.assertNotEqual(result.returncode, 0)

    def test_subkey_recipe_removes_the_primary_secret_without_cryptid(self):
        from test_plugin_pgp import credential, subkey

        schema = {
            "credentials": {
                "primary": credential("Recipe <recipe@example.invalid>"),
                "child": subkey("primary", "signing"),
            }
        }
        plugin_pgp.verbs.apply(self.request(schema, "primary"))
        self.restrict_path()
        self.execute(plugin_pgp.verbs.VERBS["recipe"](self.request(schema, "child")))
        current = generations.current(self.home.artifact("secret", "pgp", "child"))
        packets = plugin_pgp.tool.sq(
            self.home.private / "inspect",
            "packet",
            "dump",
            str(current.path / "key.pgp"),
        )
        primary_packet = packets.split("Secret-Subkey Packet", 1)[0]
        self.assertIn("S2K: Private\n          Tag: 101", primary_packet)
        self.assertEqual(packets.count("Secret-Subkey Packet"), 1)
        self.assertFalse(
            (current.path / "sq-home" / "subkey-with-primary.pgp").exists()
        )
        self.assertFalse((current.path / "sq-home" / "gnupg").exists())

    def test_standalone_materialization_preserves_literal_role_values(self):
        from cryptid.plugin_yubikey.recipe import recipe

        device = "token.with.dots"
        sources = {
            "openpgp": {"user": "  $(never execute) `false` '  "},
            "piv": {"management-key": "left=right"},
        }
        expected = {}
        for applet, values in sources.items():
            box = self.home.prospective("secret", "yubikey", f"{device}/{applet}")
            with generations.stage(box) as staged:
                (staged.path / roles.FILE).write_text(roles.render(values))
                staged.commit()
            expected.update(
                {
                    f"{applet.upper()}_{key.upper().replace('-', '_')}": value
                    for key, value in values.items()
                }
            )
        answer = recipe(
            {
                "target": {
                    "kind": "materializations",
                    "type": "yubikey",
                    "name": device,
                    "attributes": {"members": list(sources), "output": "literal.env"},
                },
                "home": {"root": str(self.home.root)},
            }
        )
        # The recipe needs only Python's standard library, not the project package.
        command = answer["steps"][-1]["commands"][0]
        command["argv"][0] = sys.executable
        self.execute(answer)
        output = Path(command["argv"][3])
        self.assertEqual(roles.parse(output.read_text()), expected)

    @unittest.skipUnless(
        os.environ.get("CRYPTID_TEST_MANIFEST"),
        "requires the unmodified evaluated full manifest",
    )
    def test_full_manifest_recipes_execute_and_outputs_are_consumable_without_cryptid(
        self,
    ):
        self.restrict_path()
        schema = json.loads(Path(os.environ["CRYPTID_TEST_MANIFEST"]).read_text())
        modules = {"pgp": plugin_pgp, "age": plugin_age, "ssh": plugin_ssh}
        # These commands do not publish metadata. Replace only explicit input
        # GENERATION placeholders with the native payload directories just produced.
        produced = {}
        names = [
            "alice/primary",
            "alice/card-sign",
            "alice/laptop-age",
            "alice/desktop-age",
            "alice/laptop-ssh",
            "recipients",
            "signers",
            "revoked-primary",
            "sealed-revocation",
        ]
        for name in names:
            request = self.request(schema, name)
            target = manifest.Manifest(schema).resolve(name)
            answer = modules[target.plugin].verbs.VERBS["recipe"](request)
            serialized = json.dumps(answer)
            for box, generation in produced.items():
                serialized = serialized.replace(
                    str(box / "GENERATION"), str(generation)
                )
            commands = self.execute(json.loads(serialized))
            for command in commands:
                if command.argv[:3] == ("mkdir", "-m", "700"):
                    for path in command.argv[3:]:
                        directory = Path(path)
                        if "@" in directory.name:
                            produced[directory.parent] = directory
        secret = next(
            path / "identity.txt"
            for box, path in produced.items()
            if str(box).endswith("age/alice/laptop-age") and "private" in box.parts
        )
        sealed = next(
            path / "sealed.age"
            for box, path in produced.items()
            if box.name == "sealed-revocation"
        )
        opened = subprocess.run(
            ["age", "-d", "-i", str(secret), str(sealed)],
            capture_output=True,
            check=True,
        )
        revoked = next(
            path / "revocation.pgp"
            for box, path in produced.items()
            if box.name == "revoked-primary"
        )
        self.assertEqual(opened.stdout, revoked.read_bytes())
        public = next(
            path / "key.pub"
            for box, path in produced.items()
            if str(box).endswith("ssh/alice/laptop-ssh") and "public" in box.parts
        )
        self.assertIn(
            "ED25519",
            subprocess.run(
                ["ssh-keygen", "-lf", str(public)],
                capture_output=True,
                text=True,
                check=True,
            ).stdout,
        )
        self.assertIsNotNone(shutil.which("sq"))

    @unittest.skipUnless(
        os.environ.get("CRYPTID_TEST_MANIFEST"),
        "requires the unmodified evaluated full manifest",
    )
    def test_applied_full_manifest_outputs_resolve_to_consumable_payloads(self):
        self.restrict_path()
        schema = json.loads(Path(os.environ["CRYPTID_TEST_MANIFEST"]).read_text())
        model = manifest.Manifest(schema)
        modules = {"pgp": plugin_pgp, "age": plugin_age, "ssh": plugin_ssh}
        for name in (
            "alice/primary",
            "alice/card-sign",
            "alice/laptop-age",
            "alice/desktop-age",
            "alice/laptop-ssh",
            "recipients",
            "signers",
            "revoked-primary",
            "sealed-revocation",
        ):
            target = model.resolve(name)
            request = json.loads(plugins.request("apply", target, model, self.home, {}))
            modules[target.plugin].verbs.VERBS["apply"](request)
        revoked = path.locate(self.home, model, "revoked-primary").file
        sealed = path.locate(self.home, model, "sealed-revocation").file
        identity = path.locate(self.home, model, "alice/laptop-age.private").file
        opened = subprocess.run(
            ["age", "-d", "-i", str(identity), str(sealed)],
            capture_output=True,
            check=True,
            timeout=10,
        )
        self.assertEqual(opened.stdout, revoked.read_bytes())
        self.assertTrue((revoked.parent / "inputs.json").is_file())
        self.assertTrue((sealed.parent / "inputs.json").is_file())
        public = path.locate(self.home, model, "alice/laptop-ssh.public").file
        subprocess.run(
            ["ssh-keygen", "-lf", str(public)],
            capture_output=True,
            check=True,
            timeout=10,
        )

    def test_closed_vault_recipe_uses_next_generation_placeholder_with_explanation(
        self,
    ):
        from cryptid import recipe

        closed_home = Home(self.home.root / "closed")
        closed_home.create()
        req = {
            "home": {"root": str(closed_home.root), "private": None},
            "target": {"name": "alice/key", "kind": "credentials", "type": "age"},
        }
        dest = recipe.destination(req, "secret")
        self.assertEqual(dest.name, "NEXT_GENERATION")
        step = recipe.prepare(dest)
        self.assertIn("NEXT_GENERATION", step.body)
        self.assertIn("NEXT_GENERATION", step.commands[-1].summary)
