"""Exercise cached-PIN delivery across a real private terminal, without hardware."""

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptid.plugin_age import terminal
from cryptid.plugin_age.errors import Refused


class CachedPin(unittest.TestCase):
    def invoke(self, body):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "age"
            executable.write_text(
                f"#!{sys.executable}\n"
                "import os, sys\n"
                "assert '654321' not in repr(sys.argv)\n"
                "assert '654321' not in repr(dict(os.environ))\n"
                "assert open(sys.argv[-1], 'rb').read() == b'ciphertext'\n"
                "def prompt(serial='12345678'):\n"
                "    os.write(0, ('Enter PIN for YubiKey with serial ' + serial + ' ').encode())\n"
                "    return os.read(0, 1024)\n" + body
            )
            executable.chmod(0o700)
            with patch.dict(os.environ, {"PATH": directory}):
                return terminal.decrypt("identity", b"ciphertext", "654321", "12345678")

    def test_delivers_cached_pin_without_echo_or_user_terminal(self):
        self.assertEqual(
            self.invoke("assert prompt() == b'654321\\n'\nos.write(1, b'plaintext')\n"),
            b"plaintext",
        )

    def test_pin_rejection_never_causes_an_automatic_retry(self):
        with self.assertRaisesRegex(Refused, "refusing an automatic retry"):
            self.invoke("prompt()\nprompt()\n")

    def test_native_error_cannot_disclose_the_pin(self):
        with self.assertRaises(Refused) as failure:
            self.invoke("prompt()\nos.write(2, b'bad 654321')\nsys.exit(1)\n")
        self.assertNotIn("654321", str(failure.exception))
        self.assertIn("[redacted]", str(failure.exception))

    def test_pin_free_policy_does_not_require_a_prompt(self):
        self.assertEqual(self.invoke("os.write(1, b'plaintext')\n"), b"plaintext")
