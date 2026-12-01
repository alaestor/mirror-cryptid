"""Execute the generated native recipes, including their failure paths."""

import os
import pty
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from cryptid import age, generations, luks
from cryptid.home import Home

PASSPHRASE = "disposable native recovery test"


class Recipes(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.home = Home(self.root / "copied home ' with spaces")
        self.home.create()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name in (
            "sh",
            "bash",
            "age",
            "tar",
            "flock",
            "mkdir",
            "mktemp",
            "chmod",
            "mv",
            "rm",
            "rmdir",
            "cmp",
            "date",
            "cp",
            "awk",
            "env",
            "sync",
        ):
            executable = shutil.which(name)
            self.assertIsNotNone(executable, f"native recovery tool missing: {name}")
            (self.bin / name).symlink_to(executable)
        self.environment = {**os.environ, "PATH": str(self.bin)}

    def fake(self, name, script):
        path = self.bin / name
        path.unlink(missing_ok=True)
        path.write_text("#!/bin/sh\n" + script + "\n")
        path.chmod(0o700)

    def execute(self, command, passphrase=PASSPHRASE):
        controlling, terminal = pty.openpty()
        try:
            process = subprocess.Popen(
                command.argv,
                stdin=terminal,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self.environment,
            )
            os.close(terminal)
            terminal = None
            try:
                os.write(controlling, ((passphrase + "\n") * 3).encode())
                stdout, stderr = process.communicate(timeout=20)
            except BaseException:
                process.kill()
                process.communicate()
                raise
        finally:
            if terminal is not None:
                os.close(terminal)
            os.close(controlling)
        return process.returncode, stdout, stderr

    def age_material(self):
        backend = age.AgeTarball(self.home)
        backend.init(PASSPHRASE)
        backend.open(PASSPHRASE)
        (self.home.private / "key").write_text("original")
        backend.close()
        # The recipes must work without any transient directory from the original home.
        copied = Home(self.root / (self.home.root.name + " relocated"))
        shutil.copytree(self.home.root, copied.root)
        self.home = copied
        return age.AgeTarball(copied)

    def test_age_recipes_recover_and_publish_without_the_application(self):
        backend = self.age_material()
        old = backend.container
        before = old.read_bytes()
        opening = backend.recovery().opening[0].commands[0]
        closing = backend.recovery().closing[0].commands[0]
        result = self.execute(opening)
        self.assertEqual(result[0], 0, result[2])
        self.assertEqual((self.home.private / "key").read_text(), "original")
        self.assertEqual(self.home.private.stat().st_mode & 0o777, 0o700)
        (self.home.private / "key").write_text("updated")
        result = self.execute(closing)
        self.assertEqual(result[0], 0, result[2])
        self.assertFalse(self.home.private.exists())
        self.assertNotEqual(backend.container, old)
        self.assertEqual(old.read_bytes(), before)
        self.assertIsNotNone(backend.generation.metadata())
        backend.open(PASSPHRASE)
        self.assertEqual((self.home.private / "key").read_text(), "updated")

    def test_age_encryption_verification_and_publication_failures_preserve_plaintext(
        self,
    ):
        for failure in ("tar", "encrypt", "verify", "mv"):
            with self.subTest(failure=failure):
                backend = self.age_material()
                backend.open(PASSPHRASE)
                (self.home.private / "key").write_text("unpublished")
                old = backend.container
                before = old.read_bytes()
                failing_tool = "age" if failure in ("encrypt", "verify") else failure
                original = (self.bin / failing_tool).resolve()
                if failure == "verify":
                    self.fake(
                        "age",
                        f'test "$1" != --decrypt || exit 23\nexec {shlex.quote(str(original))} "$@"',
                    )
                else:
                    self.fake(failing_tool, "exit 23")
                try:
                    result = self.execute(backend.recovery().closing[0].commands[0])
                finally:
                    (self.bin / failing_tool).unlink()
                    (self.bin / failing_tool).symlink_to(original)
                self.assertNotEqual(result[0], 0)
                self.assertEqual(backend.container, old)
                self.assertEqual(old.read_bytes(), before)
                self.assertEqual((self.home.private / "key").read_text(), "unpublished")
                self.assertIn(b"working data retained", result[2])
                self.assertEqual(list(self.home.root.rglob("*.tar")), [])
                # Keep each injected failure independent of the next copied home.
                self.home = Home(self.root / ("next-" + failure))
                self.home.create()

    def test_age_failed_open_does_not_publish_a_partial_private_tree(self):
        backend = self.age_material()
        self.fake("tar", "exit 23")
        result = self.execute(backend.recovery().opening[0].commands[0])
        self.assertNotEqual(result[0], 0)
        self.assertFalse(self.home.private.exists())

    def luks_material(self):
        backend = luks.Luks(self.home)
        with generations.stage(self.home.vault_directory) as staged:
            (staged.path / backend.filename).write_bytes(b"disposable-image")
            staged.commit()
        self.fake("sudo", 'exec "$@"')
        self.fake("id", 'test "$1" = -u && echo 1000')
        # These stand-ins are the only mount/device operations this test can execute.
        self.fake("cryptsetup", "exit 0")
        self.fake("mount", "exit 0")
        self.fake("mountpoint", "exit 1")
        return backend

    def test_luks_recipes_create_work_directory_and_publish_before_removing_image(self):
        backend = self.luks_material()
        old = backend.container
        self.assertFalse(backend.working.parent.exists())
        result = self.execute(backend.recovery().opening[0].commands[0])
        self.assertEqual(result[0], 0, result[2])
        self.assertEqual(backend.working.stat().st_mode & 0o777, 0o600)
        backend.working.write_bytes(b"modified-image")
        result = self.execute(backend.recovery().closing[0].commands[0])
        self.assertEqual(result[0], 0, result[2])
        self.assertEqual(backend.container.read_bytes(), b"modified-image")
        self.assertEqual(old.read_bytes(), b"disposable-image")
        self.assertFalse(backend.working.exists())
        self.assertIsNotNone(backend.generation.metadata())

    def test_luks_failed_publication_keeps_pending_image_for_retry(self):
        backend = self.luks_material()
        result = self.execute(backend.recovery().opening[0].commands[0])
        self.assertEqual(result[0], 0, result[2])
        old = backend.container
        backend.working.write_bytes(b"pending-image")
        original = (self.bin / "mv").resolve()
        self.fake("mv", "exit 23")
        result = self.execute(backend.recovery().closing[0].commands[0])
        self.assertNotEqual(result[0], 0)
        self.assertEqual(backend.container, old)
        self.assertEqual(backend.working.read_bytes(), b"pending-image")
        (self.bin / "mv").unlink()
        (self.bin / "mv").symlink_to(original)
        result = self.execute(backend.recovery().closing[0].commands[0])
        self.assertEqual(result[0], 0, result[2])
        self.assertEqual(backend.container.read_bytes(), b"pending-image")

    def test_luks_root_recovery_without_sudo_keeps_source_if_sync_fails(self):
        backend = self.luks_material()
        self.fake("id", 'test "$1" = -u && echo 0')
        (self.bin / "sudo").unlink()
        result = self.execute(backend.recovery().opening[0].commands[0])
        self.assertEqual(result[0], 0, result[2])
        backend.working.write_bytes(b"pending-image")

        self.fake("sync", "exit 23")
        result = self.execute(backend.recovery().closing[0].commands[0])

        self.assertEqual(result[0], 23, result[2])
        self.assertEqual(backend.working.read_bytes(), b"pending-image")
        self.assertEqual(backend.container.read_bytes(), b"pending-image")
        self.assertIn(os.fsencode(backend.container.parent), result[2])
