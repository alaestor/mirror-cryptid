"""The operator prompt uses a synthetic terminal and never invokes token tools."""

import fcntl
import os
import pty
import select
import signal
import subprocess
import termios
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "helpers/fido-askpass.sh"


class Askpass(unittest.TestCase):
    def test_without_a_terminal_refuses_promptly(self):
        result = subprocess.run(
            ["bash", str(SCRIPT), "Enter PIN for authenticator:"],
            start_new_session=True,
            capture_output=True,
            timeout=3,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"requires a controlling terminal", result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_non_pin_requests_are_not_answered(self):
        result = subprocess.run(
            ["bash", str(SCRIPT), "Enter passphrase:"], capture_output=True, timeout=3
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_pin_is_not_echoed_to_the_terminal(self):
        self.prompt(b"secret-test-pin\n")

    def test_cancellation_restores_terminal_echo(self):
        self.prompt(None)

    def test_empty_pin_prints_cancellation_and_restores_echo(self):
        self.prompt(b"\n")

    def prompt(self, answer):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        original = termios.tcgetattr(slave)

        def terminal():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        with subprocess.Popen(
            ["bash", str(SCRIPT), "Enter PIN for authenticator:"],
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            preexec_fn=terminal,
        ) as process:
            transcript = b""
            deadline = time.monotonic() + 3
            while b"FIDO PIN: " not in transcript:
                if (
                    time.monotonic() > deadline
                    or not select.select([master], [], [], 1)[0]
                ):
                    process.kill()
                    self.fail("no labeled FIDO prompt")
                transcript += os.read(master, 4096)
            self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
            if answer is None:
                process.send_signal(signal.SIGTERM)
                # Bash handles a trapped signal after its blocking read returns.
                os.write(master, b"\n")
            else:
                os.write(master, answer)
            stdout, stderr = process.communicate(timeout=3)
            while select.select([master], [], [], 0)[0]:
                transcript += os.read(master, 4096)
        self.assertEqual(termios.tcgetattr(slave), original)
        expected_code = 143 if answer is None else (1 if answer == b"\n" else 0)
        self.assertEqual(process.returncode, expected_code, stderr)
        self.assertEqual(stdout, b"" if answer in (None, b"\n") else answer)
        if answer in (None, b"\n"):
            after_prompt = transcript.split(b"FIDO PIN: ", 1)[1]
            self.assertIn(b"\n", after_prompt)
            self.assertIn(b"FIDO PIN entry cancelled", after_prompt)
        self.assertNotIn(b"secret-test-pin", transcript + stderr)
        self.assertIn(b"not PIV", transcript)
