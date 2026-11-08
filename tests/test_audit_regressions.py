"""Regressions for the safety boundaries identified in the repository audit."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptid import generations
from cryptid.home import Home
from cryptid.plugin_pgp import mint, verbs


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
                commands = build(
                    tool_home, primary, key, certificate, attributes
                )
                complete = Path(commands[0][commands[0].index("--output") + 1])
                keyring = Path(commands[1][-3])
                for path in (tool_home, complete, keyring, key):
                    self.assertTrue(path.is_relative_to(home.private), path)
                scratch_paths.append(tool_home.parent)
                raise KeyboardInterrupt

            with patch.object(verbs.scope, "gate"), patch.object(
                verbs.mint, "mint_subkey", side_effect=interrupted
            ), patch.object(verbs.tool, "run", side_effect=AssertionError("native call")):
                # Keep the real command builder available inside the interceptor.
                with self.assertRaises(KeyboardInterrupt):
                    verbs._apply_subkey(home, {"name": "subkey"}, {
                        "certifiedBy": "primary.private", "purpose": "encryption",
                        "algorithm": "ed25519",
                    }, {})
            self.assertTrue(scratch_paths)
            self.assertTrue(all(not path.exists() for path in scratch_paths))
