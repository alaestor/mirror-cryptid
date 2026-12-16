"""The ssh plugin, driven against the real `ssh-keygen`.

Software-key tests use real native tools. Hardware-boundary tests use explicit
doubles and do not establish physical-token behavior.

This file deliberately does not import from or subclass either of the other two plugins'
tests. The three look alike on purpose — the duplication is the evidence
`plan/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks` argues from, and the
places where this file *cannot* mirror `test_plugin_age.py` (a group with no joint
operation to prove, a proof that needs the vault open, a public half whose consumer is a
host) are the findings this plugin was written to produce.

The manifest under test is the real one where the check provides it, following the other
two files' pattern: `checks.unit` evaluates `tests/schema/valid/full.nix` and hands the
result over, since Nix cannot run inside a build sandbox. The fallback keeps this file
runnable outside that check and is a narrow handwritten fixture, not full-manifest integration.
"""

import copy
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from ykman import device as ykman_device
from yubikit import piv as yubikit_piv
from yubikit.core.smartcard import SmartCardConnection

import cryptid
from cryptid import generations, manifest, plugin_ssh, plugins
from cryptid.home import Home
from cryptid.home import Refused as HomeRefused
from cryptid.manual import Command
from cryptid.plugin_ssh import piv

import hardware_fakes


class PIVScope(unittest.TestCase):
    def setUp(self):
        self.target = {
            "name": "alice/ca/yubikey-test",
            "attributes": {
                "credential": "alice/ca",
                "device": "yubikey-test",
                "serial": "33205814",
                "config": {
                    "slot": "9c",
                    "pinPolicy": "once",
                    "touchPolicy": "never",
                },
            },
        }
        self.schema = {
            "credentials": {
                "alice/ca": {
                    "purpose": "signing",
                    "policy": {"maxExposure": "hardware"},
                    "config": {"algorithm": "ecdsa-p256"},
                }
            }
        }

    def test_copy_to_piv_accepts_hardware_exposure(self):
        self.assertEqual(piv.check(self.target, self.schema)["serial"], "33205814")
        ceiling = plugin_ssh.verbs.describe({})["requires"]
        for verb in ("plan", "apply", "proof-plan", "proof"):
            self.assertIn({"pin": True}, ceiling[verb])
            self.assertIn({"touch": True}, ceiling[verb])
            self.assertIn({"card-present": True}, ceiling[verb])

    def test_copy_to_piv_proof_plan_does_not_prompt_before_import(self):
        target = {
            **self.target,
            "kind": "landings",
            "attributes": {**self.target["attributes"], "recipe": "copy-to-piv"},
        }

        with tempfile.TemporaryDirectory() as directory:
            planned = plugin_ssh.verbs.proof_plan(
                {"target": target, "schema": self.schema, "home": {"root": directory}}
            )

        self.assertEqual(planned["requires"], [])
        self.assertNotIn("actions", planned)

    def test_copy_to_piv_recovery_names_the_landing_and_vault_source(self):
        target = {
            **self.target,
            "kind": "landings",
            "attributes": {**self.target["attributes"], "recipe": "copy-to-piv"},
        }
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.private.mkdir()
            with generations.stage(
                home.artifact("secret", "ssh", "alice/ca")
            ) as staged:
                (staged.path / "key").write_text("private placeholder")
                staged.commit()
            with generations.stage(
                home.artifact("public", "ssh", "alice/ca")
            ) as staged:
                (staged.path / "key.pub").write_text("public placeholder")
                staged.commit()
            recovered = plugin_ssh.landing.landing_recover(
                {"target": target, "schema": self.schema, "home": {"root": directory}}
            )

        rendered = json.dumps(recovered)
        self.assertIn(target["name"], rendered)
        self.assertIn("piv keys import", rendered)
        self.assertIn("serial 33205814", rendered)
        self.assertIn("slot 9c", rendered)
        self.assertIn("Delete COPY", rendered)

    def test_copy_to_piv_refuses_offline_exposure(self):
        self.schema["credentials"]["alice/ca"]["policy"]["maxExposure"] = "offline"

        with self.assertRaises(plugin_ssh.errors.Refused):
            piv.check(self.target, self.schema)

    def test_copy_to_piv_translates_the_schema_touch_policy_for_yubikit(self):
        scoped = piv.check(self.target, self.schema)
        self.assertEqual(scoped["touch_policy"], "never")
        self.assertIn(scoped["touch_policy"], piv.TOUCH_POLICIES)

    def test_copy_to_piv_probe_names_its_finding(self):
        with tempfile.TemporaryDirectory() as directory:
            result = piv.landing_probe(
                {
                    "target": self.target,
                    "schema": self.schema,
                    "home": {"root": directory},
                }
            )
        self.assertEqual(result["facts"]["exists"], False)
        self.assertEqual(
            result["findings"][0]["name"], "ssh-piv-landing-nothing-recorded"
        )

    def test_copy_to_piv_plan_marks_an_existing_key_import_as_destructive(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.private.mkdir()
            with generations.stage(
                home.artifact("secret", "ssh", "alice/ca")
            ) as staged:
                (staged.path / "key").write_text("test key")
                staged.commit()

            planned = piv.landing_plan(
                {
                    "target": self.target,
                    "schema": self.schema,
                    "home": {"root": directory},
                }
            )

        action = plugins.Action.parse(planned["actions"][0])
        self.assertTrue(action.destructive)
        self.assertEqual(action.kind, "generative")
        self.assertIn("vault-unlocked", planned["requires"])
        self.assertIn({"card-present": "yubikey-test"}, planned["requires"])
        self.assertFalse(any("touch" in r for r in planned["requires"]))

    def test_copy_to_piv_plan_marks_a_batched_import_as_destructive(self):
        with tempfile.TemporaryDirectory() as directory:
            Home(Path(directory)).private.mkdir()
            self.target["attributes"]["config"]["touchPolicy"] = "always"
            planned = piv.landing_plan(
                {
                    "target": self.target,
                    "schema": self.schema,
                    "home": {"root": directory},
                    "promised": ["alice/ca"],
                }
            )

        action = plugins.Action.parse(planned["actions"][0])
        self.assertTrue(action.destructive)
        self.assertEqual(action.kind, "generative")
        self.assertIn(
            {
                "touch": {
                    "device": "yubikey-test",
                    "operation": "ssh.piv.sign",
                    "phase": "PIV signing proof (slot 9c)",
                    "source": "declared",
                    "policy": "always",
                    "member": None,
                }
            },
            planned["requires"],
        )

    def test_copy_to_piv_plan_refuses_while_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(plugin_ssh.errors.Refused, "vault is closed"):
                piv.landing_plan(
                    {
                        "target": self.target,
                        "schema": self.schema,
                        "home": {"root": directory},
                    }
                )

    def test_copy_to_piv_imports_directly_via_piv_session(self):
        self.target["attributes"]["config"]["touchPolicy"] = "always"
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.private.mkdir()
            minted = Path(directory) / "minted"
            subprocess.run(
                [
                    "ssh-keygen",
                    "-q",
                    "-t",
                    "ecdsa",
                    "-b",
                    "256",
                    "-N",
                    "",
                    "-f",
                    str(minted),
                ],
                check=True,
                capture_output=True,
            )
            with generations.stage(
                home.artifact("secret", "ssh", "alice/ca")
            ) as staged:
                shutil.copyfile(minted, staged.path / "key")
                staged.commit()
            with generations.stage(
                home.artifact("public", "ssh", "alice/ca")
            ) as staged:
                shutil.copyfile(minted.with_suffix(".pub"), staged.path / "key.pub")
                staged.commit()
            source = (
                generations.current(home.artifact("secret", "ssh", "alice/ca")).path
                / "key"
            )

            imported = []

            def inspect_import(scoped, management_key, private_path, **_kwargs):
                self.assertEqual(scoped["touch_policy"], "always")
                self.assertEqual(management_key, "00" * 24)
                self.assertEqual(private_path, source)
                imported.append(private_path)

            with (
                patch.object(piv, "_secret", side_effect=["00" * 24, "123456"]),
                patch.object(piv, "_import_key", side_effect=inspect_import),
                patch.object(
                    piv, "_challenge", return_value=(True, "signed")
                ) as challenge,
            ):
                applied = piv.landing_apply(
                    {
                        "target": self.target,
                        "schema": self.schema,
                        "home": {"root": directory},
                    }
                )

            current = generations.current(
                home.artifact("public", "ssh", self.target["name"])
            )
            self.assertIsNotNone(current)
            record = json.loads((current.path / "landing.json").read_text())
            self.assertEqual(
                record["line"], minted.with_suffix(".pub").read_text().strip()
            )
            self.assertEqual(applied["observed"]["generation"], current.name)
            request = {
                "target": self.target,
                "schema": self.schema,
                "home": {"root": directory},
            }
            challenge.assert_called_once_with(
                piv.check(self.target, self.schema),
                "123456",
                record["line"],
                request=request,
            )
            self.assertEqual(piv.landing_plan(request), {"requires": [], "actions": []})
            with (
                patch.object(piv, "_secret") as secret,
                patch.object(piv, "_import_key") as mutate,
                patch.object(piv, "_challenge") as repeated_challenge,
            ):
                self.assertEqual(piv.landing_apply(request)["actions"], [])
            secret.assert_not_called()
            mutate.assert_not_called()
            repeated_challenge.assert_not_called()
            self.assertEqual(
                generations.current(
                    home.artifact("public", "ssh", self.target["name"])
                ),
                current,
            )
            self.assertEqual(
                piv.landing_proof_plan(request)["requires"],
                [
                    "vault-unlocked",
                    {"card-present": "yubikey-test"},
                    {"pin": "yubikey-test.piv.pin"},
                    {
                        "touch": {
                            "device": "yubikey-test",
                            "operation": "ssh.piv.sign",
                            "phase": "PIV signing proof (slot 9c)",
                            "source": "declared",
                            "policy": "always",
                            "member": None,
                        }
                    },
                ],
            )
            self.assertEqual(piv.landing_probe(request)["facts"]["exists"], None)
            with (
                patch.object(piv, "_secret", return_value="123456"),
                patch.object(piv, "_challenge", return_value=(True, "signed")),
            ):
                self.assertEqual(piv.landing_proof(request)["result"], "proved")
            with (
                patch.object(piv, "_secret", return_value="123456"),
                patch.object(piv, "_challenge", return_value=(False, "wrong key")),
            ):
                self.assertEqual(piv.landing_proof(request)["result"], "failed")

            self.assertEqual(len(imported), 1)
            self.assertIn("BEGIN OPENSSH PRIVATE KEY", source.read_text())

    def test_copy_to_piv_refuses_source_or_policy_drift_before_authenticating(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.private.mkdir()
            with generations.stage(
                piv.scope.public_artifact(home, "alice/ca")
            ) as staged:
                (staged.path / piv.PUBLIC).write_text("original key")
                staged.commit()
            request = {
                "target": self.target,
                "schema": self.schema,
                "home": {"root": directory},
            }
            original = {**piv.check(self.target, self.schema), "line": "original key"}
            for changes in ({"line": "other key"}, {"touch_policy": "on"}):
                with generations.stage(
                    piv.scope.public_artifact(home, self.target["name"])
                ) as staged:
                    (staged.path / piv.LANDING_RECORD).write_text(
                        json.dumps(original | changes)
                    )
                    staged.commit()
                for verb in (piv.landing_plan, piv.landing_apply):
                    with (
                        self.subTest(changes=changes, verb=verb.__name__),
                        patch.object(piv, "_secret") as secret,
                        patch.object(piv, "_import_key") as mutate,
                        self.assertRaisesRegex(
                            plugin_ssh.errors.Refused,
                            "differs from the recorded PIV source or slot policy",
                        ),
                    ):
                        verb(request)
                    secret.assert_not_called()
                    mutate.assert_not_called()

    def test_copy_to_piv_does_not_record_an_unproved_import(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.private.mkdir()
            with generations.stage(
                home.artifact("secret", "ssh", "alice/ca")
            ) as staged:
                (staged.path / "key").write_text("private placeholder")
                staged.commit()
            with generations.stage(
                home.artifact("public", "ssh", "alice/ca")
            ) as staged:
                (staged.path / "key.pub").write_text("public placeholder")
                staged.commit()

            request = {
                "target": self.target,
                "schema": self.schema,
                "home": {"root": directory},
            }
            with (
                patch.object(piv, "_secret", side_effect=["00" * 24, "123456"]),
                patch.object(piv, "_import_key") as imported,
                patch.object(piv, "_challenge", return_value=(False, "wrong key")),
            ):
                with self.assertRaisesRegex(plugin_ssh.errors.Refused, "proof failed"):
                    piv.landing_apply(request)

            imported.assert_called_once()
            self.assertIsNone(
                generations.current(home.artifact("public", "ssh", self.target["name"]))
            )

    def test_piv_challenge_uses_only_the_declared_serial(self):
        private = ec.generate_private_key(ec.SECP256R1())
        line = (
            private.public_key()
            .public_bytes(
                serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
            )
            .decode()
        )
        wrong = MagicMock()
        right = MagicMock()
        scoped = piv.check(self.target, self.schema)
        with (
            patch.object(
                ykman_device,
                "list_all_devices",
                return_value=[
                    (wrong, SimpleNamespace(serial=27413718)),
                    (right, SimpleNamespace(serial=33205814)),
                ],
            ),
            patch.object(yubikit_piv, "PivSession") as session,
        ):
            session.return_value.get_certificate.return_value = (
                piv._build_slot_certificate(private, self.target["name"])
            )
            session.return_value.get_slot_metadata.return_value = SimpleNamespace(
                pin_policy=yubikit_piv.PIN_POLICY.ONCE,
                touch_policy=yubikit_piv.TOUCH_POLICY.NEVER,
            )
            session.return_value.sign.side_effect = lambda _slot, _kind, data, _hash: (
                private.sign(data, ec.ECDSA(hashes.SHA256()))
            )
            proved, _ = piv._challenge(scoped, "123456", line)

        self.assertTrue(proved)
        wrong.open_connection.assert_not_called()
        right.open_connection.assert_called_once_with(SmartCardConnection)
        session.return_value.verify_pin.assert_called_once_with("123456")
        self.assertEqual(
            session.return_value.sign.call_args.args[0], yubikit_piv.SLOT.SIGNATURE
        )
        self.assertEqual(
            session.return_value.sign.call_args.args[1], yubikit_piv.KEY_TYPE.ECCP256
        )
        self.assertEqual(len(session.return_value.sign.call_args.args[2]), 32)

    def test_piv_challenge_rejects_a_different_key_in_the_slot(self):
        expected = ec.generate_private_key(ec.SECP256R1()).public_key()
        actual = ec.generate_private_key(ec.SECP256R1())
        line = expected.public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        ).decode()
        device = MagicMock()
        with (
            patch.object(
                ykman_device,
                "list_all_devices",
                return_value=[(device, SimpleNamespace(serial=33205814))],
            ),
            patch.object(yubikit_piv, "PivSession") as session,
        ):
            session.return_value.get_slot_metadata.return_value = SimpleNamespace(
                pin_policy=yubikit_piv.PIN_POLICY.ONCE,
                touch_policy=yubikit_piv.TOUCH_POLICY.NEVER,
            )
            session.return_value.get_certificate.return_value.public_key.return_value = expected
            session.return_value.sign.side_effect = lambda _slot, _kind, data, _hash: (
                actual.sign(data, ec.ECDSA(hashes.SHA256()))
            )
            proved, reason = piv._challenge(
                piv.check(self.target, self.schema), "123456", line
            )

        self.assertFalse(proved)
        self.assertIn("signed with a different key", reason)

    def test_piv_challenge_refuses_if_the_declared_serial_is_absent(self):
        line = (
            ec.generate_private_key(ec.SECP256R1())
            .public_key()
            .public_bytes(
                serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
            )
            .decode()
        )
        wrong = MagicMock()
        with patch.object(
            ykman_device,
            "list_all_devices",
            return_value=[(wrong, SimpleNamespace(serial=27413718))],
        ):
            proved, reason = piv._challenge(
                piv.check(self.target, self.schema), "123456", line
            )

        self.assertFalse(proved)
        self.assertIn("33205814", reason)
        wrong.open_connection.assert_not_called()


TARGET = "alice/laptop-ssh"

FALLBACK = {
    "schemaVersion": 1,
    "vault": {"provider": "age-tarball"},
    "identities": {
        "alice": {"meta": {"description": ""}},
    },
    "credentials": {
        TARGET: {
            "type": "ssh",
            "class": "secret",
            "purpose": "authentication",
            "policy": {"maxExposure": "offline", "rotationCadence": "1y"},
            "identity": "alice",
            "device": None,
            "host": None,
            "recovery": None,
            "config": {
                "algorithm": "ed25519",
            },
        }
    },
}


def evaluated() -> dict:
    provided = os.environ.get("CRYPTID_TEST_MANIFEST")

    if provided:
        real = json.loads(Path(provided).read_text())
        # Keep these credential-focused cases narrow. The unmodified full manifest
        # and native output consumers are exercised in test_recipes.py.
        real.pop("outputs", None)
        return real

    # A copy, because the scope tests edit the credential they are handed and a shared
    # fallback would leak those edits into every test that ran after them.
    return copy.deepcopy(FALLBACK)


def have_ssh_keygen() -> bool:
    return shutil.which("ssh-keygen") is not None


GROUP_MEMBERS = ("group/one", "group/two")


def credential() -> dict:
    return {
        "type": "ssh",
        "class": "secret",
        "purpose": "authentication",
        "policy": {"maxExposure": "offline", "rotationCadence": "1y"},
        "identity": None,
        "device": None,
        "host": None,
        "recovery": None,
        "config": {"algorithm": "ed25519"},
    }


def group_schema(*, gated: bool = False) -> dict:
    """A group of SSH keys, which is an `authorized_keys` file and nothing more.

    `mutually-encryptable` is still refused for this plugin at eval time
    (tests/schema/refused/ssh-group-mutually-encryptable.nix) -- it is not on this
    plugin's menu. `gated` instead selects its own published recipe, `grant-usable`:
    every grant in the file proved usable before `apply` commits.
    """
    return {
        "schemaVersion": 1,
        "vault": {"provider": "age-tarball"},
        "identities": {},
        "credentials": {name: credential() for name in GROUP_MEMBERS},
        "groups": {
            "builders": {
                "materializedBy": "ssh",
                "members": [{"name": name} for name in GROUP_MEMBERS],
                "output": "authorized_keys",
                "class": "public",
                "recipe": "grant-usable" if gated else None,
                "policy": {"max-exposure": None},
            }
        },
        "outputs": {},
    }


def install(root: Path) -> Path:
    """Put a real `cryptid-plugin-ssh` on `$PATH`, the way core expects to find one."""
    binaries = root / "bin"
    binaries.mkdir(exist_ok=True)
    executable = binaries / "cryptid-plugin-ssh"
    # `src`, found off `cryptid` itself rather than off `plugin_ssh`: a plugin may be one
    # file or a package (`plugin_ssh/__init__.py`), one directory apart from `src` either
    # way, and only `cryptid`'s own nesting is fixed.
    src = Path(cryptid.__file__).parent.parent
    # The interpreter by path, not by `env`: a build sandbox has no /usr/bin/env.
    executable.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        f"sys.path.insert(0, {str(src)!r})\n"
        "from cryptid.plugin_ssh import main\n"
        "raise SystemExit(main())\n"
    )
    executable.chmod(executable.stat().st_mode | stat.S_IEXEC)

    return binaries


class Plugin(unittest.TestCase):
    """An app home with an open vault, and requests shaped exactly as core sends them."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)
        self.home = Home(self.root)
        self.home.create()
        self.schema = evaluated()
        self.manifest = manifest.Manifest(self.schema)

    def open_vault(self) -> None:
        """`private/` existing is what "the vault is open" means (home.py)."""
        self.home.private.mkdir(exist_ok=True)

    def on_path(self) -> None:
        """For tests that drive core, which spawns the plugin rather than importing it."""
        binaries = install(self.root)
        patcher = patch.dict(os.environ, {"PATH": f"{binaries}:{os.environ['PATH']}"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def request(self, verb: str, name: str = TARGET) -> dict:
        """The real request, built by core's own serializer rather than by hand."""
        target = self.manifest.resolve(name)
        encoded = plugins.request(verb, target, self.manifest, self.home, {})
        return json.loads(encoded)

    def run_verb(self, verb: str, name: str = TARGET) -> dict:
        return plugin_ssh.verbs.VERBS[verb](self.request(verb, name))

    def secret(self):
        return generations.current(self.home.artifact("secret", "ssh", TARGET))

    def public(self):
        return generations.current(self.home.artifact("public", "ssh", TARGET))


class Describe(Plugin):
    def test_reports_only_what_this_segment_implements(self):
        described = plugin_ssh.verbs.describe({})

        self.assertEqual(described["purposes"], ["authentication", "signing"])
        self.assertEqual(described["exposures"], ["offline", "hardware"])
        self.assertIn("ed25519", described["algorithms"])
        self.assertIn("ecdsa-p256", described["algorithms"])
        self.assertIn("mldsa44-ed25519", described["algorithms"])

    def test_says_nothing_about_hardware_key_types(self):
        # `-sk` is plan/09-hardware-credentials. A plugin that advertised it and then
        # refused would be lying in the one answer core trusts without running anything.
        described = plugin_ssh.verbs.describe({})

        self.assertNotIn("ed25519-sk", described["algorithms"])
        self.assertNotIn("ecdsa-sk", described["algorithms"])

    def test_offers_proof_like_every_plugin(self):
        # `proof` is mandatory: declining is something this plugin says in the
        # answer, not something core infers from a missing verb.
        self.assertIn("proof", plugin_ssh.verbs.describe({})["verbs"])
        self.assertIn("proof", plugin_ssh.verbs.VERBS)

    def test_names_the_files_it_owns(self):
        artifacts = plugin_ssh.verbs.describe({})["artifacts"]

        self.assertEqual(artifacts["secret"], ["key"])
        self.assertEqual(artifacts["public"], ["key.pub"])


class Plan(Plugin):
    def test_nothing_minted_is_generative_work(self):
        self.open_vault()
        answer = self.run_verb("plan")

        self.assertEqual(answer["requires"], ["vault-unlocked"])
        self.assertEqual(
            [action["kind"] for action in answer["actions"]], ["generative"]
        )

    def test_a_closed_vault_declines_to_guess(self):
        answer = self.run_verb("plan")

        self.assertEqual(answer["requires"], ["vault-unlocked"])
        self.assertEqual(answer["actions"][0]["kind"], "generative")
        # The caveat itself is core's line to say, once for the whole run.
        self.assertNotIn("the vault is closed", answer["actions"][0]["summary"])

    def test_prints_the_public_sibling_it_will_have_to_discard(self):
        # `ssh-keygen` writes `<f>.pub` beside the private key with no flag to stop it, and
        # this plugin's two halves live in two trees. Removing that sibling is real work
        # inside the vault, so `plan` prints it rather than doing it invisibly.
        self.open_vault()
        commands = self.run_verb("plan")["actions"][0]["commands"]
        discard = [command for command in commands if command["argv"][0] == "rm"]

        self.assertEqual(len(discard), 1)
        self.assertTrue(discard[0]["argv"][-1].endswith("key.pub"))

    def test_mutates_nothing(self):
        self.open_vault()
        self.run_verb("plan")

        self.assertIsNone(self.secret())
        self.assertIsNone(self.public())

    def test_the_derive_step_declares_a_capture(self):
        # `-y` prints to stdout and has no `-o`, so the printed sequence is only
        # honest if the disposition is structural rather than left to the summary's prose.
        self.open_vault()
        commands = self.run_verb("plan")["actions"][0]["commands"]
        derive = [
            command
            for command in commands
            if command["argv"][:2] == ["ssh-keygen", "-y"]
        ]

        self.assertEqual(len(derive), 1)
        self.assertTrue(derive[0]["capture"].endswith("key.pub"))

    @unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
    def test_the_printed_sequence_is_executable_as_printed(self):
        # The property `explain` exists for: a person copying these lines verbatim into a
        # shell gets the same result `apply` would have produced, capture and all.
        self.open_vault()
        commands = self.run_verb("plan")["actions"][0]["commands"]

        for entry in commands:
            subprocess.run(Command.parse(entry).render(), shell=True, check=True)

        secret = self.secret()
        public = self.public()

        self.assertIsNotNone(secret)
        self.assertIsNotNone(public)
        self.assertTrue((secret.path / "key").is_file())
        self.assertTrue((public.path / "key.pub").is_file())
        self.assertFalse((secret.path / "key.pub").exists())
        self.assertTrue((public.path / "key.pub").read_text().startswith("ssh-"))


class Scope(Plugin):
    """What this plugin refuses to mint, refused before anything happens."""

    def edited(self, **changes) -> dict:
        request = self.request("plan")
        attributes = request["target"]["attributes"]

        for key, value in changes.items():
            if key == "exposure":
                attributes["policy"]["maxExposure"] = value
            elif key in attributes.get("config", {}):
                attributes["config"][key] = value
            else:
                attributes[key] = value

        return request

    def test_a_signing_credential(self):
        planned = plugin_ssh.verbs.plan(self.edited(purpose="signing"))

        self.assertEqual(planned["requires"], ["vault-unlocked"])
        self.assertEqual(planned["actions"][0]["kind"], "generative")

    def test_a_hardware_credential(self):
        # Hardware exposure permits a landing but does not imply one. Without a
        # generating recipe, the credential is minted in the vault.
        planned = plugin_ssh.verbs.plan(
            self.edited(exposure="hardware", device="yubikey-primary")
        )

        self.assertEqual(planned["requires"], ["vault-unlocked"])
        self.assertEqual(planned["actions"][0]["kind"], "generative")

    def test_a_host_resident_credential(self):
        with self.assertRaises(plugin_ssh.errors.Refused):
            plugin_ssh.verbs.plan(self.edited(exposure="host-resident", host="builder"))

    def test_an_algorithm_it_cannot_mint(self):
        with self.assertRaises(plugin_ssh.errors.Refused):
            plugin_ssh.verbs.plan(self.edited(algorithm="rsa"))


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class Apply(Plugin):
    def test_mints_a_keypair_on_both_sides_of_the_vault_boundary(self):
        self.open_vault()
        self.run_verb("apply")

        self.assertIsNotNone(self.secret())
        self.assertIsNotNone(self.public())
        self.assertTrue((self.secret().path / "key").is_file())
        self.assertTrue((self.public().path / "key.pub").is_file())

    def test_the_private_key_carries_no_passphrase(self):
        # The vault is this material's confidentiality boundary; a passphrase would be a
        # second secret nothing manages. `-y` succeeding without a prompt is the proof.
        self.open_vault()
        self.run_verb("apply")

        derived = plugin_ssh.tool.run(
            ["ssh-keygen", "-y", "-f", str(self.secret().path / "key")]
        )

        self.assertTrue(derived.decode().startswith("ssh-ed25519 "))

    def test_no_public_sibling_is_left_inside_the_vault(self):
        self.open_vault()
        self.run_verb("apply")

        self.assertFalse((self.secret().path / "key.pub").exists())
        self.assertEqual(sorted(path.name for path in self.secret().files()), ["key"])

    def test_the_public_line_carries_no_secret_material(self):
        self.open_vault()
        self.run_verb("apply")

        line = (self.public().path / "key.pub").read_text()

        self.assertIn("ssh-ed25519", line)
        self.assertNotIn("PRIVATE KEY", line)

    def test_the_public_line_names_the_credential_in_its_comment(self):
        # The comment is free text OpenSSH ignores entirely, which makes it this plugin's
        # to fix: a stable comment is what keeps a re-derived line byte-identical, and a
        # group's materialization compares bytes.
        self.open_vault()
        self.run_verb("apply")

        self.assertEqual(
            (self.public().path / "key.pub").read_text().split(maxsplit=2)[2].strip(),
            TARGET,
        )

    def test_both_halves_share_a_write_timestamp(self):
        self.open_vault()
        self.run_verb("apply")

        self.assertEqual(self.secret().written, self.public().written)

    def test_applying_twice_mints_nothing_new(self):
        self.open_vault()
        self.run_verb("apply")
        first = self.secret().name

        answer = self.run_verb("apply")

        self.assertEqual(answer["actions"], [])
        self.assertEqual(self.secret().name, first)

    def test_planning_after_apply_has_nothing_to_do(self):
        self.open_vault()
        self.run_verb("apply")

        self.assertEqual(self.run_verb("plan"), {"requires": [], "actions": []})

    def test_a_closed_vault_refuses(self):
        with self.assertRaises(plugin_ssh.errors.Refused):
            self.run_verb("apply")

    def test_a_failing_selftest_refuses_before_minting(self):
        self.open_vault()

        with patch.object(
            plugin_ssh.scope,
            "gate",
            side_effect=plugin_ssh.errors.Refused("selftest failed"),
        ):
            with self.assertRaises(plugin_ssh.errors.Refused):
                self.run_verb("apply")

        self.assertIsNone(self.secret())
        self.assertIsNone(self.public())

    def test_a_failed_mint_leaves_no_staging_behind(self):
        self.open_vault()

        with patch.object(
            plugin_ssh.tool,
            "run",
            side_effect=plugin_ssh.errors.Refused("ssh-keygen broke"),
        ):
            with self.assertRaises(plugin_ssh.errors.Refused):
                self.run_verb("apply")

        self.assertIsNone(self.secret())
        self.assertIsNone(self.public())
        self.assertEqual(list(self.home.private.rglob("*.staging")), [])

    def test_a_key_that_cannot_sign_is_never_committed(self):
        self.open_vault()

        with patch.object(
            plugin_ssh.sign, "round_trip", return_value=(False, "no signature")
        ):
            with self.assertRaises(plugin_ssh.errors.Refused) as refusal:
                self.run_verb("apply")

        self.assertIn("failed its own proof", str(refusal.exception))
        self.assertIsNone(self.secret())
        self.assertIsNone(self.public())
        self.assertEqual(list(self.home.private.rglob("*.staging")), [])


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class Reconciliation(Plugin):
    def setUp(self):
        super().setUp()
        self.open_vault()
        self.run_verb("apply")
        shutil.rmtree(self.public().path)

    def test_public_side_is_derived_from_the_committed_private_key(self):
        minted = self.secret().name
        planned = self.run_verb("plan", f"{TARGET}.public")

        self.assertEqual([action["kind"] for action in planned["actions"]], ["derived"])

        applied = self.run_verb("apply", f"{TARGET}.public")

        self.assertEqual([action["kind"] for action in applied["actions"]], ["derived"])
        self.assertEqual(self.secret().name, minted)
        self.assertEqual(self.public().written, self.secret().written)
        self.assertEqual(self.run_verb("proof")["result"], "proved")
        self.assertEqual(self.run_verb("apply")["actions"], [])

    def test_failed_public_proof_leaves_no_public_generation(self):
        with patch.object(plugin_ssh.sign, "round_trip", return_value=(False, "bad")):
            with self.assertRaisesRegex(
                plugin_ssh.errors.Refused, "failed its own proof"
            ):
                self.run_verb("apply", f"{TARGET}.public")

        self.assertIsNone(self.public())
        self.assertIsNotNone(self.secret())

    def test_failed_selftest_leaves_the_private_half_unmodified(self):
        minted = self.secret()
        with (
            patch.object(
                plugin_ssh.scope,
                "gate",
                side_effect=plugin_ssh.errors.Refused("selftest failed"),
            ),
            self.assertRaisesRegex(plugin_ssh.errors.Refused, "selftest failed"),
        ):
            self.run_verb("apply", f"{TARGET}.public")

        self.assertEqual(self.secret(), minted)
        self.assertIsNone(self.public())


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class Probe(Plugin):
    def test_reports_the_algorithm_off_the_public_line(self):
        self.open_vault()
        self.run_verb("apply")

        self.assertEqual(self.run_verb("probe")["observed"]["algorithm"], "ed25519")

    def test_stays_touchless_with_the_vault_closed(self):
        self.open_vault()
        self.run_verb("apply")
        shutil.rmtree(self.home.private)

        answer = self.run_verb("probe")

        self.assertTrue(answer["facts"]["exists"])
        self.assertEqual(answer["observed"]["algorithm"], "ed25519")

    def test_distinguishes_an_unread_vault_from_a_missing_private_key(self):
        self.open_vault()
        self.run_verb("apply")
        shutil.rmtree(self.home.private)

        self.assertIsNone(self.run_verb("probe")["observed"]["private"])

    def test_reports_reality_rather_than_the_record(self):
        self.assertFalse(self.run_verb("probe")["facts"]["exists"])

    def test_a_missing_private_key_is_a_finding(self):
        self.open_vault()
        self.run_verb("apply")
        (self.secret().path / "key").unlink()

        findings = self.run_verb("probe")["findings"]

        self.assertTrue(
            any(finding["level"] == "problem" for finding in findings), findings
        )


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class Judgment(Plugin):
    """Declared versus observed, which is the only disagreement this plugin reports."""

    def test_it_confirms_the_declared_algorithm(self):
        self.open_vault()
        self.run_verb("apply")

        findings = self.run_verb("probe")["findings"]

        self.assertIn("ok", [finding["level"] for finding in findings])

    def test_declared_versus_observed_drift_is_a_problem(self):
        findings = plugin_ssh.verbs.algorithm_agrees("ed25519", "ecdsa-p256")

        self.assertEqual(findings[0]["level"], "problem")

    def test_an_unrecognized_key_type_warns_rather_than_confirms(self):
        findings = plugin_ssh.verbs.algorithm_agrees("ed25519", None)

        self.assertEqual(findings[0]["level"], "warning")

    def test_fido2_public_key_types_report_their_underlying_algorithm(self):
        self.assertEqual(
            plugin_ssh.scope.algorithm_of("sk-ssh-ed25519@openssh.com AAAA"),
            "ed25519",
        )
        self.assertEqual(
            plugin_ssh.scope.algorithm_of("sk-ecdsa-sha2-nistp256@openssh.com AAAA"),
            "ecdsa-p256",
        )

    def test_an_options_prefix_is_not_a_key_line_this_plugin_reads(self):
        # Options are a property of a grant of access, not of a key. A line carrying them
        # is not something this plugin produces, and reading one as a key would be reading
        # somebody else's policy as this credential's identity.
        self.assertIsNone(
            plugin_ssh.scope.algorithm_of(
                'restrict,command="x" ssh-ed25519 AAAA comment'
            )
        )


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class Proof(Plugin):
    def test_a_successful_proof_on_freshly_minted_material(self):
        self.open_vault()
        self.run_verb("apply")

        answer = self.run_verb("proof")

        self.assertEqual(answer["result"], "proved", answer["reason"])

    def test_nothing_minted_is_failed_not_not_applicable(self):
        self.open_vault()

        self.assertEqual(self.run_verb("proof")["result"], "failed")

    def test_a_hardware_exposure_credential_declines_rather_than_fails(self):
        # Unlike the case above, this one was never going to be minted here: the landing
        # holds the key and proves it. `failed` would make a bare `cryptid proof`
        # permanently red on any schema that lands a key on a token.
        answer = plugin_ssh.verbs.proof(
            {
                "target": {
                    "kind": "credentials",
                    "name": "alice/card-login",
                    "attributes": {
                        "class": "secret",
                        "policy": {"maxExposure": "hardware"},
                    },
                },
                "home": {"root": str(self.root)},
                "schema": {
                    "landings": {
                        "alice/card-login/token": {
                            "credential": "alice/card-login",
                            "recipe": "generate-on-card",
                        }
                    }
                },
            }
        )

        self.assertEqual(answer["result"], "not-applicable")
        self.assertIn("its landing", answer["reason"])

    def test_a_closed_vault_raises_rather_than_answers(self):
        # An SSH key proves itself by signing, which needs the private half. With the vault
        # shut, `proof` was called without its own declared `vault-unlocked` requirement
        # met — a wrong call, not a fact about the target to answer over.
        self.open_vault()
        self.run_verb("apply")
        shutil.rmtree(self.home.private)

        with self.assertRaises(HomeRefused):
            self.run_verb("proof")

    def test_a_corrupted_private_key_fails_proof(self):
        self.open_vault()
        self.run_verb("apply")
        (self.secret().path / "key").write_text("not a key\n")

        self.assertEqual(self.run_verb("proof")["result"], "failed")

    def test_a_public_line_from_another_key_fails_proof(self):
        self.open_vault()
        self.run_verb("apply")

        other = self.root / "other"
        plugin_ssh.tool.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)]
        )
        stranger = (
            plugin_ssh.tool.run(["ssh-keygen", "-y", "-f", str(other)]).decode().strip()
        )
        (self.public().path / "key.pub").write_text(stranger + "\n")

        self.assertEqual(self.run_verb("proof")["result"], "failed")

    def test_a_proof_leaves_nothing_on_any_filesystem(self):
        # `ssh-keygen -Y verify` takes paths, not stdin, for both the allowed-signers list
        # and the signature. They are pipes under /dev/fd rather than files, so a proof is
        # zero-trace: no plaintext reaches any filesystem, even transiently.
        self.open_vault()
        self.run_verb("apply")
        before = sorted(path.name for path in self.secret().files())

        self.assertEqual(self.run_verb("proof")["result"], "proved")
        self.assertEqual(sorted(path.name for path in self.secret().files()), before)


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class Recover(Plugin):
    def test_nothing_minted_says_so_plainly(self):
        steps = self.run_verb("recover")["steps"]

        self.assertIn("never been created", steps[0]["body"])

    def test_it_names_no_cryptid_verb(self):
        self.open_vault()
        self.run_verb("apply")

        commands = [
            command
            for step in self.run_verb("recover")["steps"]
            for command in step["commands"]
        ]
        self.assertTrue(commands)
        self.assertTrue(
            all(Path(command["argv"][0]).name != "cryptid" for command in commands)
        )

    def test_it_tells_an_operator_the_public_half_is_re_derivable(self):
        self.open_vault()
        self.run_verb("apply")

        rendered = json.dumps(self.run_verb("recover"))

        self.assertIn("ssh-keygen", rendered)
        self.assertIn("-y", rendered)


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class Group(Plugin):
    """An `authorized_keys` file: a list of independent grants, not a joint artifact."""

    def setUp(self):
        super().setUp()
        self.schema = group_schema()
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

    def mint_members(self) -> None:
        for member in GROUP_MEMBERS:
            self.run_verb("apply", member)

    def merged(self):
        return generations.current(self.home.artifact("public", "ssh", "builders"))

    def move_member_artifacts_to_landing(
        self, member: str, landing: str, *, serial: str | None = "33205814"
    ) -> None:
        self.schema["credentials"][member]["policy"]["maxExposure"] = "hardware"
        declaration: dict = {
            "credential": member,
            "recipe": "generate-on-card",
            "device": "yubikey-primary",
            "config": {"verifyRequired": False, "touchRequired": True},
            "artifacts": {"public": ["key.pub"], "secret": ["key"]},
        }
        if serial is not None:
            declaration["serial"] = serial
        self.schema.setdefault("landings", {})[landing] = declaration
        self.manifest = manifest.Manifest(self.schema)

        for side in ("public", "secret"):
            source = self.home.artifact(side, "ssh", member)
            current = generations.current(source)
            assert current is not None
            with generations.stage(self.home.artifact(side, "ssh", landing)) as staging:
                for owned in current.files():
                    shutil.copy2(owned, staging.path / owned.name)
                staging.commit()
            shutil.rmtree(source)

    def test_plan_never_requires_the_vault(self):
        self.mint_members()

        self.assertEqual(self.run_verb("plan", "builders")["requires"], [])

    def test_apply_merges_every_member_key(self):
        self.mint_members()
        self.run_verb("apply", "builders")

        content = (self.merged().path / "authorized_keys").read_text()
        lines = [line for line in content.splitlines() if not line.startswith("#")]

        self.assertEqual(len(lines), len(GROUP_MEMBERS))
        self.assertTrue(all(line.startswith("ssh-ed25519 ") for line in lines))

    def test_the_file_names_which_member_each_line_is(self):
        self.mint_members()
        self.run_verb("apply", "builders")

        content = (self.merged().path / "authorized_keys").read_text()

        for member in GROUP_MEMBERS:
            self.assertIn(f"# {member}", content)

    def test_apply_defers_the_merge_when_a_member_has_no_key_yet(self):
        """A group is a DAG a member at a time, not a batch: a member that has
        simply never been minted yet defers the merge rather than refusing outright, so
        naming a bare member cascades into this without also aborting that member's own
        mint in the same `apply`.
        """
        self.run_verb("apply", GROUP_MEMBERS[0])

        applied = self.run_verb("apply", "builders")

        self.assertEqual(applied["actions"][0]["kind"], "derived")
        self.assertIn(GROUP_MEMBERS[1], applied["actions"][0]["summary"])
        self.assertIsNone(self.merged())

    def test_plan_reports_the_merge_when_every_missing_member_is_promised(self):
        request = self.request("plan", "builders")
        request["promised"] = list(GROUP_MEMBERS)

        planned = plugin_ssh.verbs.plan(request)

        self.assertIn("merge 2 member key(s)", planned["actions"][0]["summary"])
        self.assertNotIn("deferring", planned["actions"][0]["summary"])

    def test_plan_still_defers_when_an_unpromised_member_is_missing(self):
        request = self.request("plan", "builders")
        request["promised"] = [GROUP_MEMBERS[0]]

        planned = plugin_ssh.verbs.plan(request)

        self.assertEqual(planned["actions"], [])
        self.assertIn("waiting for every member", planned["deferred"])

    def test_probe_reports_a_fresh_merge_as_matching(self):
        self.mint_members()
        self.run_verb("apply", "builders")

        answer = self.run_verb("probe", "builders")

        self.assertTrue(answer["facts"]["exists"])
        self.assertIn("ok", [finding["level"] for finding in answer["findings"]])

    def test_probe_before_anything_is_merged_reports_absence(self):
        self.mint_members()

        self.assertFalse(self.run_verb("probe", "builders")["facts"]["exists"])

    def test_a_re_derivation_with_no_change_commits_nothing(self):
        self.mint_members()
        self.run_verb("apply", "builders")
        first = self.merged().name

        self.run_verb("apply", "builders")

        self.assertEqual(self.merged().name, first)

    def test_plan_does_not_skip_a_group_whose_member_will_change(self):
        self.mint_members()
        self.run_verb("apply", "builders")
        self.assertEqual(self.run_verb("plan", "builders")["actions"], [])
        request = self.request("plan", "builders")
        for selector in (GROUP_MEMBERS[0], f"{GROUP_MEMBERS[0]}.public"):
            with self.subTest(selector=selector):
                request["promised"] = [selector]
                self.assertEqual(
                    plugin_ssh.verbs.plan(request)["actions"][0]["kind"], "derived"
                )

    def test_membership_change_makes_the_file_stale_and_apply_re_derives_it(self):
        self.mint_members()
        self.run_verb("apply", "builders")
        first = self.merged().name

        self.schema["groups"]["builders"]["members"] = [{"name": GROUP_MEMBERS[0]}]
        self.manifest = manifest.Manifest(self.schema)

        answer = self.run_verb("probe", "builders")
        self.assertIn("problem", [finding["level"] for finding in answer["findings"]])

        self.run_verb("apply", "builders")
        self.assertNotEqual(self.merged().name, first)

    def test_proof_proves_every_grant_rather_than_a_joint_operation(self):
        # The one place this plugin cannot mirror `plugin_age`: there is no operation two
        # members take part in together, so the honest question is whether every grant in
        # the file is one its member can still use.
        self.mint_members()
        self.run_verb("apply", "builders")

        answer = self.run_verb("proof", "builders")

        self.assertEqual(answer["result"], "proved", answer["reason"])
        self.assertIn("every grant", answer["reason"])

    def test_apply_and_proof_use_a_hardware_members_landing_artifacts(self):
        self.mint_members()
        self.move_member_artifacts_to_landing(GROUP_MEMBERS[0], "hardware/group-one")

        self.run_verb("apply", "builders")

        self.assertIn(
            f"# {GROUP_MEMBERS[0]}",
            (self.merged().path / "authorized_keys").read_text(),
        )
        with patch.object(
            plugin_ssh.group.binding, "resolve", return_value="/dev/hidraw0"
        ) as resolved:
            self.assertEqual(self.run_verb("proof", "builders")["result"], "proved")
        resolved.assert_called_once_with("33205814")

    def test_proof_fails_before_anything_is_materialized(self):
        self.mint_members()

        self.assertEqual(self.run_verb("proof", "builders")["result"], "failed")

    def test_a_members_lost_private_key_fails_the_groups_proof(self):
        self.mint_members()
        self.run_verb("apply", "builders")

        secret = generations.current(
            self.home.artifact("secret", "ssh", GROUP_MEMBERS[0])
        )
        (secret.path / "key").unlink()

        answer = self.run_verb("proof", "builders")

        self.assertEqual(answer["result"], "failed")
        self.assertIn(GROUP_MEMBERS[0], answer["reason"])

    def test_proof_with_the_vault_closed_raises_rather_than_answers(self):
        self.mint_members()
        self.run_verb("apply", "builders")
        shutil.rmtree(self.home.private)

        with self.assertRaises(HomeRefused):
            self.run_verb("proof", "builders")

    def test_recover_describes_the_file_without_naming_cryptid(self):
        self.mint_members()
        self.run_verb("apply", "builders")

        rendered = json.dumps(self.run_verb("recover", "builders"))

        self.assertIn("authorized_keys", rendered)


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class GatedGroup(Plugin):
    """A `grant-usable` group: `apply` commits only if every member's own proof passes."""

    def setUp(self):
        super().setUp()
        self.schema = group_schema(gated=True)
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

    def mint_members(self) -> None:
        for member in GROUP_MEMBERS:
            self.run_verb("apply", member)

    def merged(self):
        return generations.current(self.home.artifact("public", "ssh", "builders"))

    def test_apply_gates_its_commit_on_every_members_own_proof(self):
        self.mint_members()
        applied = self.run_verb("apply", "builders")

        self.assertIn(
            "proved by each member's signature", applied["actions"][0]["summary"]
        )
        self.assertEqual(self.run_verb("proof", "builders")["result"], "proved")

    def test_a_members_lost_private_key_fails_the_gate_and_leaves_no_trace(self):
        self.mint_members()

        secret = generations.current(
            self.home.artifact("secret", "ssh", GROUP_MEMBERS[0])
        )
        (secret.path / "key").unlink()

        with self.assertRaises(plugin_ssh.errors.Refused):
            self.run_verb("apply", "builders")

        self.assertIsNone(self.merged())


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class ThroughCore(Plugin):
    """Core spawning the real executable, reading the real pipe."""

    def setUp(self):
        super().setUp()
        self.on_path()
        self.open_vault()

    def test_core_plans_and_applies_through_the_real_executable(self):
        target = self.manifest.resolve(TARGET)

        planned = plugins.call("plan", target, self.manifest, self.home)
        self.assertEqual(planned["requires"], ["vault-unlocked"])

        plugins.call("apply", target, self.manifest, self.home)
        self.assertIsNotNone(self.secret())

    def test_core_can_prove_through_the_real_executable(self):
        target = self.manifest.resolve(TARGET)

        plugins.call("apply", target, self.manifest, self.home)
        proved = plugins.call("proof", target, self.manifest, self.home)

        self.assertEqual(proved["result"], "proved", proved["reason"])

    def test_a_refusal_reaches_core_as_a_plugin_error(self):
        shutil.rmtree(self.home.private)
        target = self.manifest.resolve(TARGET)

        with self.assertRaises(plugins.PluginError):
            plugins.call("apply", target, self.manifest, self.home)


LANDING_DEVICE = "yubikey-primary"
LANDING_CREDENTIAL = "alice/card-login"
LANDING_NAME = f"{LANDING_CREDENTIAL}/{LANDING_DEVICE}"
LANDING_APPLICATION = "ssh:alice"


def landing_schema(**config_overrides) -> dict:
    """Built by hand, the way `test_plugin_age.py`'s/`test_plugin_pgp.py`'s own
    `landing_schema` are -- Nix cannot run inside a unit test, and this shape (already
    flattened to `landings.<credential>/<device>`) is what `manifest.Manifest.resolve`
    expects regardless of which evaluator produced it (`tests/schema/valid/landing-ssh.nix`
    is the real one this mirrors)."""
    config = {
        "discoverable": True,
        "application": LANDING_APPLICATION,
        "verifyRequired": False,
        "touchRequired": True,
    }
    config.update(config_overrides)

    return {
        "schemaVersion": 1,
        "vault": {"provider": "age-tarball"},
        "identities": {},
        "devices": {
            LANDING_DEVICE: {"serial": "12345678", "meta": {"description": ""}}
        },
        "credentials": {
            LANDING_CREDENTIAL: {
                "type": "ssh",
                "purpose": "authentication",
                "policy": {"maxExposure": "hardware"},
                "config": {"algorithm": "ed25519"},
            }
        },
        "landings": {
            LANDING_NAME: {
                "type": "ssh",
                "credential": LANDING_CREDENTIAL,
                "device": LANDING_DEVICE,
                "serial": "12345678",
                "recipe": "generate-on-card",
                "config": config,
            }
        },
    }


class Landing(unittest.TestCase):
    """`landings`-kind `plan`/`apply`/`probe`/`proof`, driven against a faked
    `ssh-keygen -t *-sk` and a real `ssh-keygen -t ed25519` underneath it.

    Unlike `plugin_age.landing`/`plugin_pgp.landing`'s own `Landing` classes, this does not
    mock `tool.run` wholesale: no hardware double exists for FIDO2 at all, but
    `landing_apply` reads the `.pub` sibling off the filesystem and then runs `sign.round_trip`
    for real (its own `-Y sign`/`-Y verify` calls, also through `tool.run`), so a fake that
    stopped at "was `tool.run` called with the right argv" would never exercise either of
    those. The fake below intercepts only the one call this environment cannot make real --
    `-t ed25519-sk`/`-t ecdsa-sk` needs an actual FIDO2 token -- and re-dispatches it to the
    real, software `-t ed25519`/`-t ecdsa` equivalent at the same `-f` path, so everything
    downstream (the `.pub` read, the proof, the commit) runs against a real OpenSSH keypair.
    """

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)
        self.home = Home(self.root)
        self.home.create()
        self.home.private.mkdir(exist_ok=True)
        self.schema = landing_schema()
        self.manifest = manifest.Manifest(self.schema)

        binding = patch.object(
            plugin_ssh.landing.binding, "resolve", return_value="/dev/hidraw0"
        )
        binding.start()
        self.addCleanup(binding.stop)
        askpass = patch.object(plugin_ssh.tool, "check_fido_askpass")
        askpass.start()
        self.addCleanup(askpass.stop)

    def request(self, verb: str) -> dict:
        target = self.manifest.resolve(LANDING_NAME)
        encoded = plugins.request(verb, target, self.manifest, self.home, {})
        request = json.loads(encoded)
        if verb == "apply":
            request["precondition"] = {
                "enroll": plugin_ssh.landing.check_landing_scope(
                    request["target"], request["schema"]
                )
            }
        return request

    def run_verb(self, verb: str) -> dict:
        return plugin_ssh.verbs.VERBS[verb](self.request(verb))

    def fake_sk_keygen(self):
        """Patches `plugin_ssh.tool.run` so a `-t *-sk` generate call actually mints a
        real, software keypair at the requested `-f` path -- see the class docstring."""
        real_run = plugin_ssh.tool.run

        def side_effect(argv, **kwargs):
            if "ed25519-sk" not in argv and "ecdsa-sk" not in argv:
                return real_run(argv, **kwargs)

            handle = argv[argv.index("-f") + 1]
            comment = argv[argv.index("-C") + 1]
            self.assertIn("device=/dev/hidraw0", argv)
            software = ["ssh-keygen", "-t", "ed25519"]

            if "ecdsa-sk" in argv:
                software = ["ssh-keygen", "-t", "ecdsa", "-b", "256"]

            software += ["-N", "", "-C", comment, "-f", handle]
            return real_run(software)

        return patch.object(plugin_ssh.tool, "run", side_effect=side_effect)

    def secret(self):
        return generations.current(self.home.artifact("secret", "ssh", LANDING_NAME))

    def public(self):
        return generations.current(self.home.artifact("public", "ssh", LANDING_NAME))

    def record(self):
        return json.loads(
            (self.public().path / plugin_ssh.landing.LANDING_RECORD).read_text()
        )


class LandingScope(Landing):
    """`check_landing_scope`'s refusals, before anything runs."""

    def edited(self, verb: str = "plan", **top) -> dict:
        request = self.request(verb)
        request["target"]["attributes"].update(top)
        return request

    def test_a_serial_less_fido_declaration_refuses(self):
        request = self.edited(serial=None)
        with self.assertRaisesRegex(plugin_ssh.errors.Refused, "requires a serial"):
            plugin_ssh.landing.landing_plan(request)

    def test_an_unknown_recipe(self):
        request = self.edited()
        request["target"]["attributes"]["recipe"] = "adopt-from-file"

        with self.assertRaises(plugin_ssh.errors.Refused):
            plugin_ssh.landing.landing_plan(request)

    def test_an_undeclared_credential(self):
        request = self.edited(credential="nobody/nothing")

        with self.assertRaises(plugin_ssh.errors.Refused):
            plugin_ssh.landing.landing_plan(request)

    def test_a_credential_of_the_wrong_purpose(self):
        schema = copy.deepcopy(self.schema)
        schema["credentials"][LANDING_CREDENTIAL]["purpose"] = "signing"
        self.manifest = manifest.Manifest(schema)
        request = self.request("plan")

        with self.assertRaises(plugin_ssh.errors.Refused):
            plugin_ssh.landing.landing_plan(request)

    def test_a_credential_of_the_wrong_exposure(self):
        schema = copy.deepcopy(self.schema)
        schema["credentials"][LANDING_CREDENTIAL]["policy"]["maxExposure"] = "offline"
        self.manifest = manifest.Manifest(schema)
        request = self.request("plan")

        with self.assertRaises(plugin_ssh.errors.Refused):
            plugin_ssh.landing.landing_plan(request)

    def test_an_algorithm_this_plugin_cannot_land_on_card(self):
        schema = copy.deepcopy(self.schema)
        schema["credentials"][LANDING_CREDENTIAL]["config"]["algorithm"] = "rsa"
        self.manifest = manifest.Manifest(schema)
        request = self.request("plan")

        with self.assertRaises(plugin_ssh.errors.Refused):
            plugin_ssh.landing.landing_plan(request)


def fido_wait(phase, source):
    return {
        "touch": {
            "device": LANDING_DEVICE,
            "phase": phase,
            "operation": "ssh.fido.enroll"
            if source == "enrollment"
            else "ssh.fido.sign",
            "source": source,
            "policy": "required",
            "member": None,
        }
    }


class LandingPlan(Landing):
    def test_nothing_recorded_is_generative_and_needs_the_vault(self):
        planned = plugin_ssh.landing.landing_plan(self.request("plan"))

        self.assertEqual(
            planned["requires"],
            [
                "vault-unlocked",
                {"card-present": LANDING_DEVICE},
                fido_wait("FIDO2 enrollment", "enrollment"),
                fido_wait("FIDO2 signing proof", "declared"),
            ],
        )
        self.assertEqual(
            [action["kind"] for action in planned["actions"]], ["generative"]
        )

    def test_never_destructive(self):
        # Module docstring: two FIDO2 credentials with different `application` strings
        # coexist, so a fresh landing never overwrites a specific prior one.
        planned = plugin_ssh.landing.landing_plan(self.request("plan"))

        self.assertNotIn("destructive", planned["actions"][0])

    @unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
    def test_already_recorded_is_a_noop(self):
        with self.fake_sk_keygen():
            plugin_ssh.landing.landing_apply(self.request("apply"))

        planned = plugin_ssh.landing.landing_plan(self.request("plan"))

        self.assertEqual(planned, {"requires": ["vault-unlocked"], "actions": []})

    def test_fido_proof_requires_presence_and_touch_only_after_enrollment(self):
        self.assertEqual(self.run_verb("proof-plan"), {"requires": []})
        with self.fake_sk_keygen():
            self.run_verb("apply")
        self.assertEqual(
            self.run_verb("proof-plan")["requires"],
            [
                "vault-unlocked",
                {"card-present": LANDING_DEVICE},
                fido_wait("FIDO2 signing proof", "declared"),
            ],
        )

    def test_touchless_signing_still_requires_touch_to_enroll(self):
        self.schema["landings"][LANDING_NAME]["config"]["touchRequired"] = False
        self.assertEqual(
            self.run_verb("plan")["requires"],
            [
                "vault-unlocked",
                {"card-present": LANDING_DEVICE},
                fido_wait("FIDO2 enrollment", "enrollment"),
            ],
        )
        with self.fake_sk_keygen():
            self.run_verb("apply")
        self.assertEqual(
            self.run_verb("proof-plan")["requires"],
            ["vault-unlocked", {"card-present": LANDING_DEVICE}],
        )

    def test_recorded_noop_budgets_unlock_and_never_reenrolls(self):
        with self.fake_sk_keygen():
            self.run_verb("apply")
        hidden = self.root / "closed-private"
        self.home.private.rename(hidden)
        try:
            planned = self.run_verb("plan")
            self.assertEqual(planned, {"requires": ["vault-unlocked"], "actions": []})
        finally:
            hidden.rename(self.home.private)
        with (
            patch.object(
                plugin_ssh.tool, "run", side_effect=AssertionError("no token use")
            ),
            patch.object(
                plugin_ssh.landing.binding,
                "resolve",
                side_effect=AssertionError("no inventory"),
            ),
        ):
            self.assertEqual(self.run_verb("apply")["actions"], [])
            (self.secret().path / plugin_ssh.landing.PRIVATE).unlink()
            with self.assertRaisesRegex(plugin_ssh.errors.Refused, "missing handle"):
                self.run_verb("apply")


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class LandingApply(Landing):
    def test_missing_or_changed_public_payload_never_authorizes_reenrollment(self):
        with self.fake_sk_keygen():
            self.run_verb("apply")
        public = self.public().path / plugin_ssh.landing.PUBLIC
        original = public.read_text()
        for replacement in (
            None,
            "ssh-ed25519 AAAAforeign",
            original + "ssh-ed25519 AAAAforeign\n",
        ):
            if replacement is None:
                public.unlink()
            else:
                public.write_text(replacement)
            with (
                self.subTest(replacement=replacement),
                patch.object(
                    plugin_ssh.tool, "run", side_effect=AssertionError("no token use")
                ),
                patch.object(
                    plugin_ssh.landing.binding,
                    "resolve",
                    side_effect=AssertionError("no device inventory"),
                ),
            ):
                for verb in ("plan", "apply"):
                    with self.assertRaisesRegex(
                        plugin_ssh.errors.Refused, "public payload"
                    ):
                        self.run_verb(verb)
                self.assertEqual(self.run_verb("proof")["result"], "failed")
                self.assertIn(
                    "ssh-landing-public-mismatch",
                    [f["name"] for f in self.run_verb("probe")["findings"]],
                )
            public.write_text(original)

    def test_declared_fido_scope_and_policy_drift_never_reenroll(self):
        with self.fake_sk_keygen():
            self.run_verb("apply")
        attrs = self.schema["landings"][LANDING_NAME]
        for field, value in (
            ("serial", "87654321"),
            ("touchRequired", False),
            ("verifyRequired", True),
            ("discoverable", False),
        ):
            where = attrs if field == "serial" else attrs["config"]
            original = where[field]
            where[field] = value
            with (
                self.subTest(field=field),
                patch.object(
                    plugin_ssh.tool,
                    "run",
                    side_effect=AssertionError("no reenrollment"),
                ),
            ):
                for verb in ("plan", "apply"):
                    with self.assertRaisesRegex(
                        plugin_ssh.errors.Refused, "scope/policy"
                    ):
                        self.run_verb(verb)
                answer = self.run_verb("probe")
                self.assertTrue(
                    any(
                        f["name"] == "ssh-landing-scope-mismatch"
                        for f in answer["findings"]
                    )
                )
                with patch.object(
                    plugin_ssh.landing.binding,
                    "resolve",
                    side_effect=AssertionError("no PIN or inventory after drift"),
                ):
                    proof = self.run_verb("proof")
                self.assertEqual(proof["result"], "failed")
                self.assertIn("scope/policy", proof["reason"])
            where[field] = original

    def test_a_closed_vault_refuses(self):
        shutil.rmtree(self.home.private)

        with self.assertRaises(plugin_ssh.errors.Refused):
            plugin_ssh.landing.landing_apply(self.request("apply"))

    def test_generates_proves_and_commits(self):
        with self.fake_sk_keygen():
            applied = plugin_ssh.landing.landing_apply(self.request("apply"))

        self.assertEqual(
            [action["kind"] for action in applied["actions"]], ["generative"]
        )
        self.assertIsNotNone(self.secret())
        self.assertIsNotNone(self.public())
        self.assertTrue((self.secret().path / plugin_ssh.landing.PRIVATE).is_file())
        self.assertTrue((self.public().path / plugin_ssh.landing.PUBLIC).is_file())

        record = self.record()
        self.assertEqual(record["application"], LANDING_APPLICATION)
        self.assertEqual(record["algorithm"], "ed25519")
        self.assertTrue(record["discoverable"])
        self.assertFalse(record["verify_required"])
        self.assertTrue(record["touch_required"])
        self.assertIn("ssh-ed25519", record["line"])

    def test_applying_twice_mints_nothing_new(self):
        with self.fake_sk_keygen():
            plugin_ssh.landing.landing_apply(self.request("apply"))
            first = self.secret().name

            applied = plugin_ssh.landing.landing_apply(self.request("apply"))

        self.assertEqual(applied["actions"], [])
        self.assertEqual(self.secret().name, first)

    def test_a_failed_proof_refuses_and_commits_nothing(self):
        with (
            self.fake_sk_keygen(),
            patch.object(
                plugin_ssh.sign, "round_trip", return_value=(False, "no signature")
            ),
        ):
            with self.assertRaises(plugin_ssh.errors.Refused) as refusal:
                plugin_ssh.landing.landing_apply(self.request("apply"))

        self.assertIn("failed its own proof", str(refusal.exception))
        self.assertIsNone(self.secret())
        self.assertIsNone(self.public())
        self.assertEqual(list(self.home.private.rglob("*.staging")), [])


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class LandingProbe(Landing):
    def test_card_credential_reads_its_landing_without_the_token(self):
        box = self.home.artifact("public", "ssh", LANDING_NAME)
        line = "sk-ssh-ed25519@openssh.com AAAA synthetic"
        with generations.stage(box) as stage:
            (stage.path / "key.pub").write_text(line + "\n")
        self.schema["landings"][LANDING_NAME]["artifacts"] = {
            "public": {"class": "public", "payload": "key.pub"}
        }
        target = self.manifest.resolve(f"{LANDING_CREDENTIAL}.public")

        def ask(verb):
            return plugin_ssh.verbs.VERBS[verb](
                json.loads(plugins.request(verb, target, self.manifest, self.home, {}))
            )

        with patch.object(
            plugin_ssh.tool, "run", side_effect=AssertionError("token access")
        ):
            observed = ask("probe")
            self.assertTrue(observed["facts"]["exists"])
            self.assertFalse(any(f["level"] == "problem" for f in observed["findings"]))
            public_gen = generations.current(
                self.home.artifact("public", "ssh", LANDING_NAME)
            )
            self.assertEqual((public_gen.path / "key.pub").read_text().strip(), line)
            self.assertIn(
                str(public_gen.path / "key.pub"), ask("recover")["steps"][0]["body"]
            )

    def test_nothing_landed_reports_exists_false_and_ok(self):
        probed = plugin_ssh.landing.landing_probe(self.request("probe"))

        self.assertFalse(probed["facts"]["exists"])
        self.assertEqual(probed["findings"][0]["level"], "ok")

    def test_a_recorded_landing_cannot_be_reconfirmed_live(self):
        with self.fake_sk_keygen():
            plugin_ssh.landing.landing_apply(self.request("apply"))

        probed = plugin_ssh.landing.landing_probe(self.request("probe"))

        self.assertIsNone(probed["facts"]["exists"])
        self.assertEqual(
            [finding["level"] for finding in probed["findings"]], ["warning"]
        )

    def test_a_declared_versus_recorded_mismatch_is_a_problem(self):
        with self.fake_sk_keygen():
            plugin_ssh.landing.landing_apply(self.request("apply"))

        schema = copy.deepcopy(self.schema)
        schema["landings"][LANDING_NAME]["config"]["application"] = "ssh:someoneelse"
        self.manifest = manifest.Manifest(schema)

        probed = plugin_ssh.landing.landing_probe(self.request("probe"))

        self.assertIn("problem", [finding["level"] for finding in probed["findings"]])


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class LandingProof(Landing):
    def test_nothing_landed_fails(self):
        proved = plugin_ssh.landing.landing_proof(self.request("proof"))

        self.assertEqual(proved["result"], "failed")

    def test_landed_but_no_secret_handle_fails(self):
        with self.fake_sk_keygen():
            plugin_ssh.landing.landing_apply(self.request("apply"))

        shutil.rmtree(self.secret().path)

        proved = plugin_ssh.landing.landing_proof(self.request("proof"))

        self.assertEqual(proved["result"], "failed")

    def test_landed_and_provable(self):
        with self.fake_sk_keygen():
            plugin_ssh.landing.landing_apply(self.request("apply"))

        proved = plugin_ssh.landing.landing_proof(self.request("proof"))

        self.assertEqual(proved["result"], "proved", proved["reason"])

    def test_a_failing_round_trip_fails_the_proof(self):
        with self.fake_sk_keygen():
            plugin_ssh.landing.landing_apply(self.request("apply"))

        with patch.object(
            plugin_ssh.sign, "round_trip", return_value=(False, "broken")
        ):
            proved = plugin_ssh.landing.landing_proof(self.request("proof"))

        self.assertEqual(proved["result"], "failed")
        self.assertEqual(proved["reason"], "broken")


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class LandingRecover(Landing):
    def test_nothing_landed_says_so_plainly(self):
        steps = plugin_ssh.landing.landing_recover(self.request("recover"))["steps"]

        self.assertIn("never been minted", steps[0]["body"])

    def test_it_names_no_cryptid_verb(self):
        with self.fake_sk_keygen():
            plugin_ssh.landing.landing_apply(self.request("apply"))

        commands = [
            command
            for step in plugin_ssh.landing.landing_recover(self.request("recover"))[
                "steps"
            ]
            for command in step["commands"]
        ]
        self.assertTrue(commands)
        self.assertTrue(
            all(Path(command["argv"][0]).name != "cryptid" for command in commands)
        )

    def test_a_discoverable_landing_names_ssh_keygen_dash_capital_k(self):
        with self.fake_sk_keygen():
            plugin_ssh.landing.landing_apply(self.request("apply"))

        rendered = json.dumps(
            plugin_ssh.landing.landing_recover(self.request("recover"))
        )

        self.assertIn("-K", rendered)

    def test_a_non_discoverable_landing_says_losing_it_is_terminal(self):
        self.schema["landings"][LANDING_NAME]["config"]["discoverable"] = False
        self.manifest = manifest.Manifest(self.schema)

        with self.fake_sk_keygen():
            plugin_ssh.landing.landing_apply(self.request("apply"))

        rendered = json.dumps(
            plugin_ssh.landing.landing_recover(self.request("recover"))
        )

        self.assertIn("terminal", rendered)
        self.assertNotIn("-K", rendered)

    def test_a_declared_recovery_pair_is_named(self):
        self.schema["credentials"][LANDING_CREDENTIAL]["meta"] = {
            "recovery": "alice/laptop-ssh-bg"
        }
        self.manifest = manifest.Manifest(self.schema)

        with self.fake_sk_keygen():
            plugin_ssh.landing.landing_apply(self.request("apply"))

        rendered = json.dumps(
            plugin_ssh.landing.landing_recover(self.request("recover"))
        )

        self.assertIn("alice/laptop-ssh-bg", rendered)


@unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
class Fido2StandIn(unittest.TestCase):
    """Task 05's tier-one recording stand-in: a real `ssh-keygen` executable on
    `$PATH` fakes only `-t ed25519-sk`/`-t ecdsa-sk`, the one call this environment cannot
    make against real hardware, and re-dispatches everything else -- the software
    generate, `-y`, `-Y sign`/`-Y verify` `landing_apply`/`sign.round_trip` also run -- to
    the real binary underneath it (`hardware_fakes._SSH_KEYGEN_SK_SOURCE`'s own docstring).

    Unlike `Landing`'s in-process `fake_sk_keygen`, this crosses a real subprocess boundary
    -- the same reason `hardware_fakes.HardwareDoubles` fakes `ykman`/`oct` as real
    executables rather than mocks -- so `tool.run`'s own argv-passing is what is actually
    under test, and the claims proved are the ones `hardware_fakes.py`'s own module
    docstring asks of every tier-one stand-in: well-formed invocations, sensible refusal
    when a token is absent, and no secret ever landing in argv or environment.
    """

    def setUp(self):
        binding = patch(
            "cryptid.plugin_ssh.landing.binding.resolve", return_value="/dev/hidraw0"
        )
        binding.start()
        self.addCleanup(binding.stop)
        askpass = patch.object(plugin_ssh.tool, "check_fido_askpass")
        askpass.start()
        self.addCleanup(askpass.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

        self.home = Home(self.root)
        self.home.create()
        self.home.private.mkdir(exist_ok=True)
        self.schema = landing_schema()
        self.manifest = manifest.Manifest(self.schema)

        real = shutil.which("ssh-keygen")
        binaries = self.root / "bin"
        binaries.mkdir()
        executable = binaries / "ssh-keygen"
        executable.write_text(
            f"#!{sys.executable}\n{hardware_fakes._SSH_KEYGEN_SK_SOURCE}"
        )
        executable.chmod(executable.stat().st_mode | stat.S_IEXEC)

        self.log_path = self.root / "fido2.log"
        self.state_path = self.root / "fido2.state"

        patcher = patch.dict(
            os.environ,
            {
                "PATH": f"{binaries}:{os.environ['PATH']}",
                "FAKE_LOG": str(self.log_path),
                "FAKE_STATE": str(self.state_path),
                "FAKE_REAL_SSH_KEYGEN": real,
            },
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def seed(self, **state) -> None:
        self.state_path.write_text(json.dumps(state))

    def calls(self, outcome: str | None = None) -> list[dict]:
        if not self.log_path.exists():
            return []
        records = [json.loads(line) for line in self.log_path.read_text().splitlines()]
        if outcome is not None:
            records = [record for record in records if record.get("outcome") == outcome]
        return records

    def request(self, verb: str) -> dict:
        target = self.manifest.resolve(LANDING_NAME)
        encoded = plugins.request(verb, target, self.manifest, self.home, {})
        request = json.loads(encoded)
        if verb == "apply":
            request["precondition"] = {
                "enroll": plugin_ssh.landing.check_landing_scope(
                    request["target"], request["schema"]
                )
            }
        return request

    def test_refuses_when_no_token_is_connected(self):
        # No `seed()` call: an empty state file is an absent token, the same shape
        # `hardware_fakes._YKMAN_SOURCE`'s own `device_for` refuses on.
        with self.assertRaises(plugin_ssh.errors.Refused):
            plugin_ssh.landing.landing_apply(self.request("apply"))

        self.assertEqual(self.calls("generate"), [])

    def test_verify_required_without_a_pin_set_refuses(self):
        schema = copy.deepcopy(self.schema)
        schema["landings"][LANDING_NAME]["config"]["verifyRequired"] = True
        self.manifest = manifest.Manifest(schema)
        self.seed(fido2_tokens={"default": {"pin_set": False}})

        with self.assertRaises(plugin_ssh.errors.Refused):
            plugin_ssh.landing.landing_apply(self.request("apply"))

        self.assertEqual(self.calls("generate"), [])

    def test_a_well_formed_generate_lands_through_a_real_subprocess_boundary(self):
        self.seed(fido2_tokens={"default": {"pin_set": True}})

        applied = plugin_ssh.landing.landing_apply(self.request("apply"))

        self.assertEqual(
            [action["kind"] for action in applied["actions"]], ["generative"]
        )

        recorded = self.calls("generate")
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["application"], LANDING_APPLICATION)
        self.assertEqual(recorded[0]["sk_type"], "ed25519-sk")

        secret = generations.current(self.home.artifact("secret", "ssh", LANDING_NAME))
        public = generations.current(self.home.artifact("public", "ssh", LANDING_NAME))
        self.assertTrue((secret.path / "key").is_file())
        self.assertTrue((public.path / "key.pub").read_text().startswith("ssh-ed25519"))

    def test_a_second_apply_mints_nothing_new_on_the_token(self):
        self.seed(fido2_tokens={"default": {"pin_set": True}})
        plugin_ssh.landing.landing_apply(self.request("apply"))

        applied = plugin_ssh.landing.landing_apply(self.request("apply"))

        self.assertEqual(applied["actions"], [])
        self.assertEqual(len(self.calls("generate")), 1)

    def test_failed_or_cancelled_proof_retries_the_same_resident_credential(self):
        for failure in ((False, "cancelled"), KeyboardInterrupt()):
            with self.subTest(failure=failure):
                # Separate homes and token inventories for the two interruption modes.
                if self.state_path.exists():
                    self.state_path.unlink()
                if self.log_path.exists():
                    self.log_path.unlink()
                for box in ("secret", "public"):
                    path = self.home.artifact(box, "ssh", LANDING_NAME)
                    if path.exists():
                        shutil.rmtree(path)
                self.seed(fido2_tokens={"default": {"pin_set": True}})
                kwargs = (
                    {"side_effect": failure}
                    if isinstance(failure, BaseException)
                    else {"return_value": failure}
                )
                with patch.object(plugin_ssh.sign, "round_trip", **kwargs):
                    with self.assertRaises(
                        (plugin_ssh.errors.Refused, KeyboardInterrupt)
                    ):
                        plugin_ssh.landing.landing_apply(self.request("apply"))
                secret_box = self.home.artifact("secret", "ssh", LANDING_NAME)
                saved = secret_box / ".pending" / "key"
                handle = saved.read_bytes()
                probed = plugin_ssh.landing.landing_probe(self.request("probe"))
                self.assertIsNone(probed["facts"]["exists"])
                self.assertEqual(probed["findings"][0]["name"], "ssh-landing-pending")
                inventory = json.loads(self.state_path.read_text())["fido2_tokens"][
                    "default"
                ]["credentials"]
                self.assertEqual(len(inventory), 1)
                plugin_ssh.landing.landing_apply(self.request("apply"))
                self.assertEqual(len(self.calls("generate")), 1)
                self.assertEqual(
                    json.loads(self.state_path.read_text())["fido2_tokens"]["default"][
                        "credentials"
                    ],
                    inventory,
                )
                self.assertEqual(
                    (generations.current(secret_box).path / "key").read_bytes(), handle
                )
                self.assertFalse(saved.parent.exists())

    def test_interrupted_publication_reuses_the_committed_secret_half(self):
        self.seed(fido2_tokens={"default": {"pin_set": True}})
        commit = generations.Staging.commit

        def fail_public(staged):
            if "public" in staged.path.parts:
                raise OSError("publication interrupted")
            return commit(staged)

        with patch.object(generations.Staging, "commit", fail_public):
            with self.assertRaisesRegex(
                plugin_ssh.errors.Refused, "Pending enrollment retained"
            ):
                plugin_ssh.landing.landing_apply(self.request("apply"))
        secret_box = self.home.artifact("secret", "ssh", LANDING_NAME)
        first = generations.current(secret_box)
        plugin_ssh.landing.landing_apply(self.request("apply"))
        self.assertEqual(generations.current(secret_box), first)
        self.assertEqual(len(self.calls("generate")), 1)

    def test_uncertain_generation_never_automatically_enrolls_again(self):
        self.seed(fido2_tokens={"default": {"pin_set": True}})
        real = plugin_ssh.tool.run

        def fail_after_enrollment(argv, **kwargs):
            result = real(argv, **kwargs)
            if "ed25519-sk" in argv:
                Path(argv[argv.index("-f") + 1] + ".pub").unlink()
                raise plugin_ssh.errors.Refused("lost public half")
            return result

        with patch.object(plugin_ssh.tool, "run", side_effect=fail_after_enrollment):
            with self.assertRaises(plugin_ssh.errors.Refused):
                plugin_ssh.landing.landing_apply(self.request("apply"))
        with self.assertRaisesRegex(plugin_ssh.errors.Refused, "outcome is uncertain"):
            plugin_ssh.landing.landing_apply(self.request("apply"))
        self.assertEqual(len(self.calls("generate")), 1)

    def test_no_secret_reaches_any_calls_argv_or_environment(self):
        # This plugin's own claim (`landing.py`'s module docstring): no PIN or touch ever
        # travels through this module at all, so the general leak scan has
        # nothing narrower to look for than the word itself never turning up structurally.
        self.seed(fido2_tokens={"default": {"pin_set": True}})
        plugin_ssh.landing.landing_apply(self.request("apply"))

        for record in self.calls():
            self.assertNotIn("pin", " ".join(record["argv"]).lower())
            self.assertNotIn(
                "FAKE_FIDO2_PIN", record["env"], "no PIN delivery channel exists"
            )


class Audit3SshRegressions(unittest.TestCase):
    def test_fido_landing_plan_does_not_probe_live_hardware(self):
        schema = landing_schema()
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.private.mkdir()
            req = {
                "target": {
                    "name": LANDING_NAME,
                    "kind": "landings",
                    "type": "ssh",
                    "attributes": schema["landings"][LANDING_NAME],
                },
                "schema": schema,
                "home": {"root": directory},
            }
            with patch.object(
                plugin_ssh.binding,
                "resolve",
                side_effect=AssertionError("plan must stay offline"),
            ):
                planned = plugin_ssh.landing.landing_plan(req)
        self.assertEqual(planned["actions"][0]["kind"], "generative")
        self.assertIn({"card-present": "yubikey-primary"}, planned["requires"])

    def test_piv_recover_with_closed_vault_still_emits_restore_steps(self):
        target = {
            "name": "alice/ca/yubikey-test",
            "kind": "landings",
            "type": "ssh",
            "attributes": {
                "recipe": "copy-to-piv",
                "credential": "alice/ca",
                "device": "yubikey-test",
                "serial": "33205814",
                "config": {
                    "slot": "9c",
                    "pinPolicy": "once",
                    "touchPolicy": "never",
                },
            },
        }
        schema = {
            "credentials": {
                "alice/ca": {
                    "purpose": "signing",
                    "policy": {"maxExposure": "hardware"},
                    "config": {"algorithm": "ecdsa-p256"},
                }
            }
        }
        with tempfile.TemporaryDirectory() as directory:
            recovered = piv.landing_recover(
                {"target": target, "schema": schema, "home": {"root": directory}}
            )
        rendered = json.dumps(recovered)
        self.assertIn("33205814", rendered)
        self.assertIn("9c", rendered)
        self.assertIn("vault was closed", rendered)

    def test_piv_recipe_has_no_nonexistent_sign_command_and_uses_trap_cleanup(self):
        target = {
            "name": "alice/ca/yubikey-test",
            "kind": "landings",
            "type": "ssh",
            "attributes": {
                "recipe": "copy-to-piv",
                "credential": "alice/ca",
                "device": "yubikey-test",
                "serial": "33205814",
                "config": {
                    "slot": "9c",
                    "pinPolicy": "once",
                    "touchPolicy": "always",
                },
            },
        }
        schema = {
            "credentials": {
                "alice/ca": {
                    "type": "ssh",
                    "purpose": "signing",
                    "policy": {"maxExposure": "hardware"},
                    "config": {"algorithm": "ecdsa-p256"},
                }
            },
            "artifacts": {
                "alice/ca.private": {
                    "credential": "alice/ca",
                    "type": "ssh",
                    "class": "secret",
                    "payload": "key",
                },
                "alice/ca.public": {
                    "credential": "alice/ca",
                    "type": "ssh",
                    "class": "public",
                    "payload": "key.pub",
                },
            },
            "deviceSecrets": {},
        }
        with tempfile.TemporaryDirectory() as directory:
            answer = plugin_ssh.verbs.recipe(
                {"target": target, "schema": schema, "home": {"root": directory}}
            )
            from cryptography import x509

            home = Home(Path(directory))
            source = (
                home.prospective("secret", "ssh", "alice/ca") / "GENERATION" / "key"
            )
            source.parent.mkdir(parents=True)
            private = ec.generate_private_key(ec.SECP256R1())
            source.write_bytes(
                private.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.OpenSSH,
                    serialization.NoEncryption(),
                )
            )
            source.chmod(0o600)
            # No device executable is reachable, even if the recipe changes.
            for executable in ("sh", "cp", "rm", "mktemp", "ssh-keygen", "openssl"):
                (home.root / executable).symlink_to(shutil.which(executable))
            stand_in = home.root / "ykman"
            stand_in.write_text(
                f"#!{shutil.which('sh')}\n"
                + 'if [ "$4" = certificates ]; then cp "$7" captured.pem; exit 42; fi\n'
            )
            stand_in.chmod(0o700)
            result = subprocess.run(
                answer["steps"][-1]["commands"][0]["argv"],
                cwd=directory,
                env={"PATH": directory},
                capture_output=True,
            )
            self.assertEqual(result.returncode, 42, result.stderr)
            cert = x509.load_pem_x509_certificate(
                (home.root / "captured.pem").read_bytes()
            )
            expected = piv._build_slot_certificate(private, target["name"])
            self.assertEqual(cert.subject, expected.subject)
            self.assertEqual(
                cert.public_key().public_numbers(),
                private.public_key().public_numbers(),
            )
            self.assertEqual(
                cert.extensions.get_extension_for_class(x509.BasicConstraints),
                expected.extensions.get_extension_for_class(x509.BasicConstraints),
            )
            self.assertFalse(list(home.private.glob("ssh-piv-import.*")))
        rendered = json.dumps(answer)
        script_text = answer["steps"][-1]["commands"][0]["argv"][-1]
        self.assertNotIn("ykman piv keys sign", rendered)
        self.assertNotIn("SCRATCH/import.pem", rendered)
        self.assertIn('"$scratch/import.pem"', script_text)
        self.assertIn("piv certificates import", script_text)
        self.assertIn("trap", rendered)
        self.assertIn("mktemp -d", rendered)

    def test_scope_fields_rejects_multiline_public_key(self):
        self.assertIsNone(plugin_ssh.scope.fields("ssh-ed25519 AAAA\nssh-ed25519 BBBB"))

    def test_pending_already_committed_cleans_up_without_resigning(self):
        schema = landing_schema()
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.private.mkdir()
            req = {
                "target": {
                    "name": LANDING_NAME,
                    "kind": "landings",
                    "type": "ssh",
                    "attributes": schema["landings"][LANDING_NAME],
                },
                "schema": schema,
                "home": {"root": directory},
            }
            scoped = plugin_ssh.landing.check_landing_scope(req["target"], schema)
            secret_box = plugin_ssh.scope.secret_artifact(home, LANDING_NAME)
            public_box = plugin_ssh.scope.public_artifact(home, LANDING_NAME)
            path, intent, _ = plugin_ssh.pending.begin(secret_box, scoped)
            (path / "key").write_text("handle")
            (path / "key.pub").write_text("sk-ssh-ed25519@openssh.com AAAA test\n")
            record = (
                json.dumps(
                    {**scoped, "line": "sk-ssh-ed25519@openssh.com AAAA test"}, indent=2
                )
                + "\n"
            )
            (path / "landing.json").write_text(record)
            with generations.stage(
                secret_box, written=intent["written"], operation=intent["operation"]
            ) as staged:
                (staged.path / "key").write_text("handle")
                staged.commit()
            with generations.stage(
                public_box, written=intent["written"], operation=intent["operation"]
            ) as staged:
                (staged.path / "key.pub").write_text(
                    "sk-ssh-ed25519@openssh.com AAAA test\n"
                )
                (staged.path / "landing.json").write_text(record)
                staged.commit()
            handle = generations.current(secret_box).path / "key"
            handle.unlink()
            with self.assertRaisesRegex(
                plugin_ssh.errors.Refused, "invalid enrollment payload"
            ):
                plugin_ssh.landing.landing_apply(req)
            self.assertEqual((path / "key").read_text(), "handle")
            handle.write_text("handle")
            public = generations.current(public_box).path / "key.pub"
            public.write_text("different\n")
            with self.assertRaisesRegex(plugin_ssh.errors.Refused, "differs"):
                plugin_ssh.landing.landing_apply(req)
            self.assertTrue(path.exists())
            public.write_bytes((path / "key.pub").read_bytes())
            with patch.object(
                plugin_ssh.binding,
                "resolve",
                side_effect=AssertionError("should not touch hardware"),
            ):
                applied = plugin_ssh.landing.landing_apply(req)
            self.assertFalse(path.exists())
            self.assertIn("cleaning up pending", applied["actions"][0]["summary"])


class PostQuantum(Plugin):
    """File-backed `mldsa44-ed25519` credentials and hardware-landing refusals."""

    def setUp(self):
        super().setUp()
        self.schema["credentials"][TARGET]["config"]["algorithm"] = "mldsa44-ed25519"
        self.manifest = manifest.Manifest(self.schema)

    @unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
    def test_apply_probe_proof_and_recipe(self):
        self.open_vault()

        applied = self.run_verb("apply")
        self.assertEqual([a["kind"] for a in applied["actions"]], ["generative"])

        pub = (self.public().path / "key.pub").read_text()
        self.assertTrue(pub.startswith("ssh-mldsa44-ed25519 "))

        probed = self.run_verb("probe")
        self.assertEqual(probed["observed"]["algorithm"], "mldsa44-ed25519")
        self.assertEqual(
            [(f["name"], f["level"]) for f in probed["findings"]],
            [("ssh-algorithm-agrees", "ok")],
        )

        proved = self.run_verb("proof")
        self.assertEqual(proved["result"], "proved")

        recipe_steps = self.run_verb("recipe")["steps"]
        argv = [
            cmd["argv"] for step in recipe_steps for cmd in step.get("commands", [])
        ]
        self.assertTrue(
            any(
                len(cmd) >= 3
                and cmd[0] == "ssh-keygen"
                and "-t" in cmd
                and "mldsa44-ed25519" in cmd
                for cmd in argv
            )
        )

        # Changing the declared algorithm to classic ed25519 must be detected as drift.
        self.schema["credentials"][TARGET]["config"]["algorithm"] = "ed25519"
        self.manifest = manifest.Manifest(self.schema)
        drifted = self.run_verb("probe")
        self.assertEqual(drifted["observed"]["algorithm"], "mldsa44-ed25519")
        self.assertTrue(
            any(
                f["name"] == "ssh-algorithm-agrees" and f["level"] == "problem"
                for f in drifted["findings"]
            )
        )

    @unittest.skipUnless(have_ssh_keygen(), "ssh-keygen is not on PATH")
    def test_grant_usable_group_mixes_pq_and_classic_keys(self):
        self.schema = group_schema(gated=True)
        self.schema["credentials"][GROUP_MEMBERS[0]]["config"]["algorithm"] = (
            "mldsa44-ed25519"
        )
        self.manifest = manifest.Manifest(self.schema)
        self.open_vault()

        for member in GROUP_MEMBERS:
            self.run_verb("apply", member)

        applied = self.run_verb("apply", "builders")
        self.assertEqual([a["kind"] for a in applied["actions"]], ["derived"])
        self.assertEqual(self.run_verb("proof", "builders")["result"], "proved")

        merged = (
            generations.current(self.home.artifact("public", "ssh", "builders")).path
            / "authorized_keys"
        ).read_text()
        self.assertIn("ssh-mldsa44-ed25519 ", merged)
        self.assertIn("ssh-ed25519 ", merged)

    def test_fido2_landing_refuses_postquantum_algorithm(self):
        schema = landing_schema()
        schema["credentials"][LANDING_CREDENTIAL]["config"]["algorithm"] = (
            "mldsa44-ed25519"
        )
        target = {
            "name": LANDING_NAME,
            "kind": "landings",
            "type": "ssh",
            "attributes": schema["landings"][LANDING_NAME],
        }
        with self.assertRaises(plugin_ssh.errors.Refused) as raised:
            plugin_ssh.landing.check_landing_scope(target, schema)
        self.assertIn("mldsa44-ed25519", str(raised.exception))

    def test_piv_landing_refuses_postquantum_algorithm(self):
        schema = {
            "credentials": {
                "alice/ca": {
                    "purpose": "signing",
                    "policy": {"maxExposure": "hardware"},
                    "config": {"algorithm": "mldsa44-ed25519"},
                }
            }
        }
        target = {
            "name": "alice/ca/yubikey-test",
            "attributes": {
                "credential": "alice/ca",
                "device": "yubikey-test",
                "serial": "33205814",
                "config": {
                    "slot": "9c",
                    "pinPolicy": "once",
                    "touchPolicy": "never",
                },
            },
        }
        with self.assertRaises(plugin_ssh.errors.Refused) as raised:
            piv.check(target, schema)
        self.assertIn("ecdsa-p256", str(raised.exception))

    def test_piv_challenge_catches_smartcard_exception(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            PublicFormat,
        )
        from smartcard.Exceptions import CardConnectionException

        key = ec.generate_private_key(ec.SECP256R1())
        pub_line = (
            key.public_key()
            .public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
            .decode()
        )
        scoped = {
            "serial": "33205814",
            "slot": "9c",
            "pin_policy": "never",
            "touch_policy": "never",
        }
        with patch(
            "cryptid.cards.connect_yubikey",
            side_effect=CardConnectionException("card removed"),
        ):
            ok, reason = piv._challenge(scoped, None, pub_line)
        self.assertFalse(ok)
        self.assertIn("card removed", reason)


class Audit4SSHRegressions(unittest.TestCase):
    def _piv_schema_and_target(self, *, pin_policy: str = "once") -> tuple[dict, dict]:
        schema = {
            "credentials": {
                "alice/ca": {
                    "type": "ssh",
                    "purpose": "signing",
                    "policy": {"maxExposure": "hardware"},
                    "config": {"algorithm": "ecdsa-p256"},
                }
            },
            "landings": {},
            "deviceSecrets": {},
        }
        target = {
            "name": "alice/ca/yubikey-test",
            "kind": "landings",
            "type": "ssh",
            "attributes": {
                "recipe": "copy-to-piv",
                "credential": "alice/ca",
                "device": "yubikey-test",
                "serial": "33205814",
                "config": {
                    "slot": "9c",
                    "pinPolicy": pin_policy,
                    "touchPolicy": "never",
                },
            },
        }
        return schema, target

    def test_piv_import_writes_matching_slot_certificate_and_challenge_checks_it(self):
        schema, target = self._piv_schema_and_target(pin_policy="once")
        scoped = piv.check(target, schema)
        private = ec.generate_private_key(ec.SECP256R1())
        pub_line = (
            private.public_key()
            .public_bytes(
                serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
            )
            .decode()
        )
        priv_bytes = private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        other_private = ec.generate_private_key(ec.SECP256R1())
        wrong_cert = piv._build_slot_certificate(other_private, "other")

        from yubikit.core.smartcard import SW, ApduError

        stored: dict[str, object] = {}
        keys = {}

        class FakeSession:
            def get_slot_metadata(self, slot):
                if slot not in keys:
                    raise ApduError(b"", SW.REFERENCE_DATA_NOT_FOUND)
                return SimpleNamespace(
                    pin_policy=stored["pin_policy"], touch_policy=stored["touch_policy"]
                )

            def get_object(self, object_id):
                if "cert" not in stored:
                    raise ApduError(b"", SW.FILE_NOT_FOUND)
                return b"occupied"

            def authenticate(self, key):
                stored["mgmt"] = key

            def put_key(self, slot, key, pin_policy, touch_policy):
                keys[slot] = key
                stored["key_slot"] = slot
                stored["pin_policy"] = pin_policy
                stored["touch_policy"] = touch_policy

            def put_certificate(self, slot, cert):
                stored["cert_slot"] = slot
                stored["cert"] = cert

            def get_certificate(self, slot):
                return stored.get("cert")

            def verify_pin(self, pin):
                stored["pin"] = pin

            def sign(self, _slot, _kind, data, _hash):
                return keys[_slot].sign(data, ec.ECDSA(hashes.SHA256()))

        fake_session = FakeSession()
        fake_conn = MagicMock()
        fake_conn.__enter__.return_value = fake_conn

        with (
            tempfile.TemporaryDirectory() as directory,
            patch("cryptid.cards.connect_yubikey", return_value=fake_conn),
            patch.object(yubikit_piv, "PivSession", return_value=fake_session),
        ):
            key_path = Path(directory) / "key"
            key_path.write_bytes(priv_bytes)
            piv._import_key(
                scoped,
                "0102030405060708090a0b0c0d0e0f101112131415161718",
                key_path,
                expected_line=pub_line,
                target_name=target["name"],
            )
            self.assertEqual(stored["cert_slot"], yubikit_piv.SLOT.SIGNATURE)
            self.assertIsNotNone(stored["cert"])

            proved, reason = piv._challenge(scoped, "123456", pub_line)
            self.assertTrue(proved, reason)

            for policy, wrong in (
                ("pin_policy", yubikit_piv.PIN_POLICY.NEVER),
                ("touch_policy", yubikit_piv.TOUCH_POLICY.ALWAYS),
            ):
                with self.subTest(policy=policy), patch.dict(stored, {policy: wrong}):
                    stored.pop("pin", None)
                    proved, reason = piv._challenge(scoped, "123456", pub_line)
                    self.assertFalse(proved)
                    self.assertIn("policy", reason)
                    self.assertNotIn("pin", stored)

            # Either interruption point (key alone or complete pair) is occupied.
            stored.pop("mgmt")
            for has_cert in (True, False):
                if not has_cert:
                    stored.pop("cert")
                with self.assertRaisesRegex(
                    plugin_ssh.errors.Refused, "already holds a key"
                ):
                    piv._import_key(scoped, "01" * 24, key_path, expected_line=pub_line)
                self.assertNotIn("mgmt", stored)

            # Missing or mismatched slot certificate fails proof (C1).
            stored["cert"] = wrong_cert
            proved_wrong, reason_wrong = piv._challenge(scoped, "123456", pub_line)
            self.assertFalse(proved_wrong)
            self.assertIn("certificate", reason_wrong)

            stored["cert"] = None
            fake_session.get_certificate = MagicMock(side_effect=ApduError(b"", 0x6A82))
            proved_missing, reason_missing = piv._challenge(scoped, "123456", pub_line)
            self.assertFalse(proved_missing)
            self.assertIn("certificate", reason_missing)

    def test_piv_import_refuses_mismatched_keypair_before_touching_card(self):
        schema, target = self._piv_schema_and_target()
        scoped = piv.check(target, schema)
        priv_a = ec.generate_private_key(ec.SECP256R1())
        pub_b = (
            ec.generate_private_key(ec.SECP256R1())
            .public_key()
            .public_bytes(
                serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
            )
            .decode()
        )
        with (
            tempfile.TemporaryDirectory() as directory,
            patch(
                "cryptid.cards.connect_yubikey",
                side_effect=AssertionError("must not connect on key mismatch"),
            ),
        ):
            key_path = Path(directory) / "key"
            key_path.write_bytes(
                priv_a.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.OpenSSH,
                    serialization.NoEncryption(),
                )
            )
            with self.assertRaisesRegex(plugin_ssh.errors.Refused, "does not match"):
                piv._import_key(
                    scoped,
                    "0102030405060708090a0b0c0d0e0f101112131415161718",
                    key_path,
                    expected_line=pub_b,
                    target_name=target["name"],
                )

    def test_piv_check_rejects_invalid_slot_and_policies(self):
        for field, bad_value in (
            ("slot", "99"),
            ("pinPolicy", "bogus"),
            ("touchPolicy", "fixed"),
        ):
            with self.subTest(field=field):
                schema, target = self._piv_schema_and_target()
                target["attributes"]["config"][field] = bad_value
                with self.assertRaises(plugin_ssh.errors.Refused):
                    piv.check(target, schema)

    def test_piv_proof_plan_omits_vault_unlocked_when_pin_policy_never(self):
        schema, target = self._piv_schema_and_target(pin_policy="never")
        scoped = piv.check(target, schema)
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            with generations.stage(
                piv.scope.public_artifact(home, "alice/ca")
            ) as staged:
                (staged.path / "key.pub").write_text("ecdsa-sha2-nistp256 AAAA\n")
                staged.commit()
            with generations.stage(
                piv.scope.public_artifact(home, target["name"])
            ) as staged:
                (staged.path / piv.LANDING_RECORD).write_text(
                    json.dumps({**scoped, "line": "ecdsa-sha2-nistp256 AAAA"})
                )
                staged.commit()
            planned = piv.landing_proof_plan(
                {"target": target, "schema": schema, "home": {"root": directory}}
            )
            self.assertNotIn("vault-unlocked", planned["requires"])
            self.assertIn({"card-present": "yubikey-test"}, planned["requires"])

    def test_piv_proof_catches_missing_secret_and_returns_failed(self):
        schema, target = self._piv_schema_and_target(pin_policy="once")
        scoped = piv.check(target, schema)
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            with generations.stage(
                piv.scope.public_artifact(home, "alice/ca")
            ) as staged:
                (staged.path / "key.pub").write_text("ecdsa-sha2-nistp256 AAAA\n")
                staged.commit()
            with generations.stage(
                piv.scope.public_artifact(home, target["name"])
            ) as staged:
                (staged.path / piv.LANDING_RECORD).write_text(
                    json.dumps({**scoped, "line": "ecdsa-sha2-nistp256 AAAA"})
                )
                staged.commit()
            result = piv.landing_proof(
                {"target": target, "schema": schema, "home": {"root": directory}}
            )
            self.assertEqual(result["result"], "failed")
            self.assertIn("piv.pin", result["reason"])

    def test_piv_plan_refuses_promised_source_when_prior_record_exists(self):
        schema, target = self._piv_schema_and_target()
        scoped = piv.check(target, schema)
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            with generations.stage(
                piv.scope.public_artifact(home, target["name"])
            ) as staged:
                (staged.path / piv.LANDING_RECORD).write_text(
                    json.dumps({**scoped, "line": "ecdsa-sha2-nistp256 OLD"})
                )
                staged.commit()
            with self.assertRaisesRegex(
                plugin_ssh.errors.Refused, "reset yubikey-test.piv"
            ):
                piv.landing_plan(
                    {
                        "target": target,
                        "schema": schema,
                        "home": {"root": directory},
                        "promised": ["alice/ca.private", "alice/ca.public"],
                    }
                )

    def test_fido_binding_failure_leaves_no_pending_and_allows_retry(self):
        schema = landing_schema()
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            home.private.mkdir(exist_ok=True)
            req = {
                "target": {
                    "name": LANDING_NAME,
                    "kind": "landings",
                    "type": "ssh",
                    "attributes": schema["landings"][LANDING_NAME],
                },
                "schema": schema,
                "home": {"root": directory},
            }
            with self.assertRaisesRegex(plugin_ssh.errors.Refused, "was not planned"):
                plugin_ssh.landing.landing_apply(req)
            req["precondition"] = plugin_ssh.landing.landing_plan(req)["precondition"]
            with (
                patch.object(
                    plugin_ssh.landing.binding,
                    "resolve",
                    side_effect=plugin_ssh.errors.Refused("two tokens attached"),
                ),
                patch.object(plugin_ssh.tool, "check_fido_askpass"),
            ):
                with self.assertRaisesRegex(
                    plugin_ssh.errors.Refused, "two tokens attached"
                ):
                    plugin_ssh.landing.landing_apply(req)

            pending_dir = (
                plugin_ssh.scope.secret_artifact(home, LANDING_NAME)
                / plugin_ssh.pending.DIRECTORY
            )
            self.assertFalse(pending_dir.exists())

    def test_duplicate_discoverable_fido_application_on_same_serial_refused(self):
        schema = landing_schema()
        schema["landings"]["alice/other/yubikey-primary"] = copy.deepcopy(
            schema["landings"][LANDING_NAME]
        )
        target = {
            "name": LANDING_NAME,
            "kind": "landings",
            "type": "ssh",
            "attributes": schema["landings"][LANDING_NAME],
        }
        with self.assertRaisesRegex(
            plugin_ssh.errors.Refused, "duplicate discoverable"
        ):
            plugin_ssh.landing.check_landing_scope(target, schema)

    def test_check_fido_askpass_enforces_non_tty_requirements(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "askpass.sh"
            script.write_text("#!/bin/sh\n")
            script.chmod(0o700)
            non_exec = Path(directory) / "not-exec.sh"
            non_exec.write_text("#!/bin/sh\n")
            non_exec.chmod(0o600)

            with patch.object(plugin_ssh.tool.sys.stdin, "isatty", return_value=False):
                with patch.dict(os.environ, {}, clear=True):
                    with self.assertRaisesRegex(
                        plugin_ssh.errors.Refused, "SSH_ASKPASS"
                    ):
                        plugin_ssh.tool.check_fido_askpass()
                with patch.dict(
                    os.environ,
                    {"SSH_ASKPASS": str(non_exec), "SSH_ASKPASS_REQUIRE": "force"},
                    clear=True,
                ):
                    with self.assertRaisesRegex(
                        plugin_ssh.errors.Refused, "executable"
                    ):
                        plugin_ssh.tool.check_fido_askpass()
                with patch.dict(os.environ, {"SSH_ASKPASS": str(script)}, clear=True):
                    with self.assertRaisesRegex(
                        plugin_ssh.errors.Refused, "SSH_ASKPASS_REQUIRE=force"
                    ):
                        plugin_ssh.tool.check_fido_askpass()
                with patch.dict(
                    os.environ,
                    {"SSH_ASKPASS": str(script), "SSH_ASKPASS_REQUIRE": "force"},
                    clear=True,
                ):
                    plugin_ssh.tool.check_fido_askpass()
                with patch.dict(
                    os.environ,
                    {"SSH_ASKPASS": str(script), "DISPLAY": ":0"},
                    clear=True,
                ):
                    plugin_ssh.tool.check_fido_askpass()

    def test_fido_group_refuses_missing_serial_and_multi_yubikey_proof(self):
        schema = group_schema()
        schema["groups"]["builders"]["recipe"] = "grant-usable"
        schema["credentials"][GROUP_MEMBERS[0]]["policy"]["maxExposure"] = "hardware"
        schema["credentials"][GROUP_MEMBERS[1]]["policy"]["maxExposure"] = "hardware"
        schema["landings"] = {
            "hw/one": {
                "credential": GROUP_MEMBERS[0],
                "recipe": "generate-on-card",
                "device": "yk1",
                "config": {"verifyRequired": False, "touchRequired": True},
            }
        }
        with tempfile.TemporaryDirectory() as directory:
            req = {
                "target": {
                    "name": "builders",
                    "kind": "groups",
                    "type": "ssh",
                    "attributes": schema["groups"]["builders"],
                },
                "schema": schema,
                "home": {"root": directory},
            }
            with self.assertRaisesRegex(
                plugin_ssh.errors.Refused, "valid decimal serial"
            ):
                plugin_ssh.group.group_plan(req)

            schema["landings"]["hw/one"]["serial"] = "33205814"
            schema["landings"]["hw/two"] = {
                "credential": GROUP_MEMBERS[1],
                "recipe": "generate-on-card",
                "device": "yk2",
                "serial": "27413718",
                "config": {"verifyRequired": False, "touchRequired": True},
            }
            with self.assertRaisesRegex(
                plugin_ssh.errors.Refused, "multiple FIDO2 authenticators"
            ):
                plugin_ssh.group.group_plan(req)

    def test_secret_group_probe_returns_none_when_vault_is_shut(self):
        schema = group_schema()
        schema["groups"]["builders"]["class"] = "secret"
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            # Vault stays closed (home.private absent).
            probed = plugin_ssh.group.group_probe(
                {
                    "target": {
                        "name": "builders",
                        "kind": "groups",
                        "type": "ssh",
                        "attributes": schema["groups"]["builders"],
                    },
                    "schema": schema,
                    "home": {"root": directory},
                }
            )
            self.assertIsNone(probed["facts"]["exists"])
            self.assertEqual(probed["findings"], [])

    def test_landing_probe_does_not_duplicate_application_mismatch(self):
        schema = landing_schema()
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            home.private.mkdir(exist_ok=True)
            req = {
                "target": {
                    "name": LANDING_NAME,
                    "kind": "landings",
                    "type": "ssh",
                    "attributes": schema["landings"][LANDING_NAME],
                },
                "schema": schema,
                "home": {"root": directory},
            }
            scoped = plugin_ssh.landing.check_landing_scope(req["target"], schema)
            with generations.stage(
                plugin_ssh.scope.public_artifact(home, LANDING_NAME)
            ) as staged:
                (staged.path / "key.pub").write_text("ssh-ed25519 AAAA\n")
                (staged.path / plugin_ssh.landing.LANDING_RECORD).write_text(
                    json.dumps(
                        {
                            **scoped,
                            "application": "ssh:other",
                            "line": "ssh-ed25519 AAAA",
                        }
                    )
                )
                staged.commit()
            probed = plugin_ssh.landing.landing_probe(req)
            names = [f["name"] for f in probed["findings"]]
            self.assertIn("ssh-landing-application-mismatch", names)
            self.assertNotIn("ssh-landing-scope-mismatch", names)

    def test_landing_plan_detects_already_committed_pending_without_touch(self):
        schema = landing_schema()
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            home.private.mkdir(exist_ok=True)
            req = {
                "target": {
                    "name": LANDING_NAME,
                    "kind": "landings",
                    "type": "ssh",
                    "attributes": schema["landings"][LANDING_NAME],
                },
                "schema": schema,
                "home": {"root": directory},
            }
            scoped = plugin_ssh.landing.check_landing_scope(req["target"], schema)
            secret_box = plugin_ssh.scope.secret_artifact(home, LANDING_NAME)
            public_box = plugin_ssh.scope.public_artifact(home, LANDING_NAME)
            path, intent, _ = plugin_ssh.pending.begin(secret_box, scoped)
            (path / "key").write_text("handle")
            (path / "key.pub").write_text("ssh-ed25519 AAAA\n")
            record = json.dumps({**scoped, "line": "ssh-ed25519 AAAA"}, indent=2) + "\n"
            (path / "landing.json").write_text(record)
            plugin_ssh.pending.publish(secret_box, intent, {"key": "handle"})
            plugin_ssh.pending.publish(
                public_box,
                intent,
                {
                    "key.pub": "ssh-ed25519 AAAA\n",
                    plugin_ssh.landing.LANDING_RECORD: record,
                },
            )
            planned = plugin_ssh.landing.landing_plan(req)
            self.assertEqual(planned["requires"], ["vault-unlocked"])


if __name__ == "__main__":
    unittest.main()
