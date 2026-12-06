"""Synthetic terminal prompts must select a typed fixture value, never guess."""

import os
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

    def test_accepts_three_argument_invocation_without_extra_command_args(self):
        result = subprocess.run(
            [
                "expect",
                str(ROOT / "hardware-double/reader/schema-prompted.exp"),
                str(ROOT / "tests/schema/prompt-answers.tcl"),
                str(self.state),
                "true",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_state_file_is_created_with_0600_and_not_saved_on_child_failure(self):
        result = self.run_driver(
            "import getpass\n"
            "assert getpass.getpass('replacement pin for token.piv.pin: ') == '654321'\n"
            "assert getpass.getpass('confirm replacement pin for token.piv.pin: ') == '654321'\n"
            "raise SystemExit(1)\n"
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.state.exists())

        ok = self.run_driver(
            "import getpass\n"
            "assert getpass.getpass('replacement pin for token.piv.pin: ') == '654321'\n"
            "assert getpass.getpass('confirm replacement pin for token.piv.pin: ') == '654321'\n"
        )
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o600)

    def test_signal_killed_child_does_not_exit_zero(self):
        result = self.run_driver(
            "import os, signal; os.kill(os.getpid(), signal.SIGTERM)"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("killed by signal", result.stderr)

    def test_missing_piv_pin_refuses_cleanly(self):
        profile = self.state.with_name("empty-profile.tcl")
        profile.write_text("set current [dict create]\nset replacement [dict create]\n")
        result = subprocess.run(
            [
                "expect",
                str(ROOT / "hardware-double/reader/schema-prompted.exp"),
                str(profile),
                str(self.state),
                sys.executable,
                "-c",
                "import getpass; getpass.getpass('Enter PIN for YubiKey with serial 123: ')",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 5)
        self.assertIn("missing current value for piv.pin", result.stderr)


@unittest.skipUnless(shutil.which("expect"), "expect is provided by the Nix unit lane")
class AgeDecryptExpect(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bindir = self.root / "bin"
        self.bindir.mkdir()
        self.fake_age = self.bindir / "age"
        self.env = {**os.environ, "PATH": f"{self.bindir}:{os.environ['PATH']}"}

    def run_age_expect(self, pin="123456"):
        return subprocess.run(
            [
                "expect",
                str(ROOT / "hardware-double/reader/age-decrypt.exp"),
                str(self.root / "id"),
                str(self.root / "ct"),
                str(self.root / "out"),
                pin,
            ],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=10,
        )

    def test_wrong_pin_message_does_not_loop(self):
        count_file = self.root / "pin_reads"
        self.fake_age.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            f"p = {str(count_file)!r}\n"
            "sys.stdout.write('Enter PIN for YubiKey with serial 12345678 ')\n"
            "sys.stdout.flush()\n"
            "line = sys.stdin.readline()\n"
            "open(p, 'a').write(line)\n"
            "sys.stderr.write('Error: Wrong PIN! 2 retries left\\n')\n"
            "sys.exit(1)\n"
        )
        self.fake_age.chmod(0o755)
        result = self.run_age_expect()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(count_file.read_text().splitlines(), ["123456"])

    def test_signal_killed_age_does_not_exit_zero(self):
        self.fake_age.write_text("#!/bin/sh\nkill -TERM $$\n")
        self.fake_age.chmod(0o755)
        result = self.run_age_expect()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("killed by signal", result.stderr)
