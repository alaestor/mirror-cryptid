"""Exercise cached-PIN delivery across a real private terminal, without hardware."""

import os
import subprocess
import sys
import tempfile
import termios
import unittest
from contextlib import suppress
from pathlib import Path
from unittest.mock import patch

from cryptid.plugin_age import terminal
from cryptid.plugin_age.errors import Refused


class CachedPin(unittest.TestCase):
    def invoke(self, body, *, pin="654321", serial="12345678", on_touch=None):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "age"
            executable.write_text(
                f"#!{sys.executable}\n"
                "import os, sys\n"
                "assert '654321' not in repr(sys.argv)\n"
                "assert '654321' not in repr(dict(os.environ))\n"
                "assert open(sys.argv[-1], 'rb').read() == b'ciphertext'\n"
                "def prompt(serial='12345678', suffix=' '):\n"
                "    os.write(0, ('Enter PIN for YubiKey with serial ' + serial + suffix).encode())\n"
                "    return os.read(0, 1024)\n" + body
            )
            executable.chmod(0o700)
            with patch.dict(os.environ, {"PATH": directory}):
                return terminal.decrypt(
                    "identity", b"ciphertext", pin, serial, on_touch=on_touch
                )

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

    def test_wrong_serial_pin_prompt_fails_fast(self):
        with self.assertRaisesRegex(Refused, "serial 99999999, expected 12345678"):
            self.invoke("prompt('99999999')\n")

    def test_accepts_colon_suffix_bidi_isolates_and_zero_padded_serial(self):
        self.assertEqual(
            self.invoke(
                "assert prompt('\\u20681234567\\u2069', ': ') == b'654321\\n'\n"
                "os.write(1, b'ok')\n",
                serial="01234567",
            ),
            b"ok",
        )

    def test_negative_diagnostic_does_not_announce_touch(self):
        self.invoke(
            "os.write(2, b'No touch required\\n')\nprompt()\n",
            on_touch=lambda: self.fail("false wait"),
        )

    def test_on_touch_invoked_on_touch_prompt(self):
        touches: list[int] = []
        self.assertEqual(
            self.invoke(
                "os.write(2, b'Please tou')\nos.write(2, b'ch your YubiKey\\nPlease touch again')\nprompt()\nos.write(1, b'ok')\n",
                on_touch=lambda: touches.append(1),
            ),
            b"ok",
        )
        self.assertEqual(touches, [1])

    def test_unbudgeted_pin_and_control_char_pin_refused(self):
        with self.assertRaisesRegex(Refused, "unbudgeted PIV PIN"):
            self.invoke("prompt()\n", pin=None)
        with self.assertRaisesRegex(Refused, "control delimiter"):
            terminal.decrypt("identity", b"ciphertext", "123\n456", "12345678")

    def test_termios_error_is_translated_to_refused(self):
        with (
            patch.object(
                terminal.termios,
                "tcgetattr",
                side_effect=termios.error("not a tty"),
            ),
            self.assertRaisesRegex(Refused, "not a tty"),
        ):
            terminal.decrypt("identity", b"ciphertext", "654321", "12345678")

    def test_communicate_timeout_kills_process_group_and_closes_fds(self):
        fd = os.memfd_create("test-age-ciphertext")
        pair = terminal.pty.openpty()
        try:
            with (
                patch.object(terminal.os, "memfd_create", return_value=fd),
                patch.object(terminal.pty, "openpty", return_value=pair),
                patch.object(terminal.termios, "tcgetattr", return_value=[0, 0, 0, 0]),
                patch.object(terminal.termios, "tcsetattr"),
                patch.object(terminal.subprocess, "Popen") as popen,
                patch.object(terminal.os, "killpg") as killpg,
                patch.object(terminal.selectors, "DefaultSelector"),
                self.assertRaisesRegex(Refused, "timed out waiting for subprocess"),
            ):
                process = popen.return_value
                process.pid = 424242
                process.poll.return_value = 0
                process.communicate.side_effect = subprocess.TimeoutExpired(
                    ["age"], 0.1
                )
                terminal.decrypt("unused", b"ciphertext", None, "1")
            killpg.assert_called_once()
            process.stdout.close.assert_called_once()
            process.stderr.close.assert_called_once()
            process.wait.assert_called_once()
            for descriptor in (fd, *pair):
                with self.assertRaises(OSError):
                    os.fstat(descriptor)
        finally:
            for descriptor in (fd, *pair):
                with suppress(OSError):
                    os.close(descriptor)
