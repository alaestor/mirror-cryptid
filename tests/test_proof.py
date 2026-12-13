"""The composition graph, walked in prove order.

`walk` only reorders and dedupes what `Manifest.resolve` already knows how to resolve, so
this needs no plugin and no real evaluator — a hand-built manifest exercises the ordering
directly.
"""

import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptid import age, cli, plugins, proof, vault
from cryptid.home import Home
from cryptid.manifest import Manifest, SchemaError

MANIFEST = Manifest(
    {
        "schemaVersion": 1,
        "vault": {"provider": "fake"},
        "identities": {},
        "credentials": {
            "alice/one": {"type": "fake", "class": "secret"},
            "alice/two": {"type": "fake", "class": "secret"},
            "alice/three": {"type": "fake", "class": "secret"},
        },
        "groups": {
            "alice/pair": {
                "materializedBy": "fake",
                # `{"name": ...}` entries, matching the real schema evaluator's own
                # ingredient shape -- see test_dispatch.py's MANIFEST_WITH_GROUP.
                "members": [{"name": "alice/one"}, {"name": "alice/two"}],
            }
        },
        "outputs": {},
    }
)


class VaultLifecycle(unittest.TestCase):
    def test_automatic_proof_open_refreshes_lineage_before_next_close(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            backend = age.AgeTarball(home)
            backend.init("disposable passphrase")
            backend.open("disposable passphrase")
            vault.record_lineage(home, backend)
            backend.close()
            target = MANIFEST.resolve("alice/one")
            answer = plugins.Answer(
                target, (plugins.Requirement("vault-unlocked"),), ()
            )
            with (
                patch.dict(os.environ, {vault.PASSPHRASE_ENV: "disposable passphrase"}),
                patch.object(cli.Manifest, "read", return_value=MANIFEST),
                patch.object(cli, "open_vault", return_value=backend),
                patch.object(cli.plugins, "ask", return_value=answer),
                patch.object(cli.plugins, "precheck"),
                patch.object(
                    cli.plugins,
                    "prove",
                    return_value=plugins.Proof(target, "proved", "ok"),
                ),
                redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(cli.run_proof(home, [target.name]), 0)
            vault.validate_lineage(home, backend)
            backend.close()
            backend.open("disposable passphrase")
            vault.reconcile_open(home, backend, False)
            vault.validate_lineage(home, backend)

    def test_proof_records_lineage_immediately_when_unlocking_even_if_pin_prompt_aborts(
        self,
    ):
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            backend = age.AgeTarball(home)
            backend.init("disposable passphrase")
            target = MANIFEST.resolve("alice/one")
            answer = plugins.Answer(
                target,
                (
                    plugins.Requirement("vault-unlocked"),
                    plugins.Requirement("pin", "yk.piv.pin"),
                ),
                (),
            )
            with (
                patch.dict(os.environ, {vault.PASSPHRASE_ENV: "disposable passphrase"}),
                patch.object(cli.Manifest, "read", return_value=MANIFEST),
                patch.object(cli, "open_vault", return_value=backend),
                patch.object(cli.plugins, "ask", return_value=answer),
                patch.object(cli.plugins, "precheck"),
                patch("sys.stdin.isatty", return_value=True),
                patch("getpass.getpass", side_effect=EOFError),
            ):
                with self.assertRaises(cli.session.Refused):
                    cli.run_proof(home, [target.name])
            self.assertTrue(home.vault_is_open)
            vault.validate_lineage(home, backend)

    def test_proof_refuses_stray_private_directory_before_opening_vault(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            home.private.mkdir(mode=0o700)
            backend = MagicMock()
            backend.status.return_value = vault.Status("luks", False, Path("/tmp/v"))
            with (
                patch.object(cli.Manifest, "read", return_value=MANIFEST),
                patch.object(cli, "open_vault", return_value=backend),
            ):
                with self.assertRaisesRegex(vault.VaultError, "without an open vault"):
                    cli.run_proof(home, ["alice/one"])
            backend.open.assert_not_called()


class Walk(unittest.TestCase):
    def test_a_lone_credential_walks_to_itself(self):
        walked = proof.walk(["alice/one"], MANIFEST)

        self.assertEqual([target.name for target in walked], ["alice/one"])

    def test_a_group_walks_after_every_member_it_names(self):
        walked = proof.walk(["alice/pair"], MANIFEST)

        self.assertEqual(
            [target.name for target in walked],
            ["alice/one", "alice/two", "alice/pair"],
        )

    def test_a_member_named_directly_is_not_proved_twice(self):
        walked = proof.walk(["alice/one", "alice/pair"], MANIFEST)

        self.assertEqual(
            [target.name for target in walked],
            ["alice/one", "alice/two", "alice/pair"],
        )

    def test_bare_proof_does_not_prove_a_groups_public_artifact_again(self):
        manifest = Manifest(
            {
                **MANIFEST.data,
                "groups": {
                    "alice/pair": {
                        "materializedBy": "fake",
                        "members": [
                            {"name": "alice/one.public"},
                            {"name": "alice/two.public"},
                        ],
                    }
                },
            }
        )
        names = [target.name for target in manifest.declared()]
        self.assertEqual([target.name for target in proof.walk(names, manifest)], names)

    def test_two_groups_sharing_a_member_still_prove_it_once(self):
        schema = dict(MANIFEST.data)
        schema["groups"] = {
            **schema["groups"],
            "alice/other-pair": {
                "materializedBy": "fake",
                "members": [{"name": "alice/two"}, {"name": "alice/three"}],
            },
        }
        manifest = Manifest(schema)

        walked = proof.walk(["alice/pair", "alice/other-pair"], manifest)

        self.assertEqual(
            [target.name for target in walked],
            ["alice/one", "alice/two", "alice/pair", "alice/three", "alice/other-pair"],
        )

    def test_an_undeclared_name_is_refused_rather_than_walked(self):
        with self.assertRaises(SchemaError):
            proof.walk(["alice/nonexistent"], MANIFEST)


if __name__ == "__main__":
    unittest.main()
