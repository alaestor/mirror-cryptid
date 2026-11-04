"""Synthetic terminal prompts must select a typed fixture value, never guess."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@unittest.skipUnless(shutil.which("expect"), "expect is provided by the Nix unit lane")
class TypedFixturePrompts(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name) / "state.tcl"

    def run_driver(self, code):
        return subprocess.run(
            [
                "expect",
                str(ROOT / "hardware-double/reader/schema-prompted.exp"),
                str(ROOT / "tests/schema/prompt-answers.tcl"),
                str(self.state),
                sys.executable,
                "-c",
                code,
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_domains_and_confirmed_replacements_survive_the_next_invocation(self):
        result = self.run_driver(
            "import getpass\n"
            "assert getpass.getpass('current pin for token.piv.pin: ') == '123456'\n"
            "assert getpass.getpass('current pin for token.piv.management-key: ') == '010203040506070801020304050607080102030405060708'\n"
            "assert getpass.getpass('current pin for token.openpgp.admin: ') == '12345678'\n"
            "assert getpass.getpass('replacement pin for token.piv.pin: ') == '654321'\n"
            "assert getpass.getpass('confirm replacement pin for token.piv.pin: ') == '654321'\n"
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result = self.run_driver(
            "import getpass; assert getpass.getpass('current pin for token.piv.pin: ') == '654321'"
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_unknown_prompt_refuses_without_sending_an_answer(self):
        result = self.run_driver(
            "import getpass; getpass.getpass('Enter unknown secret: '); raise AssertionError('must not answer')"
        )
        self.assertEqual(result.returncode, 5, result.stdout + result.stderr)
        self.assertIn("unrecognized prompt", result.stderr)

    def test_child_failure_is_not_hidden_by_terminal_driver(self):
        self.assertEqual(self.run_driver("raise SystemExit(23)").returncode, 23)
