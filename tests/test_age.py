"""The age-tarball backend, exercised against the real `age` and `tar`.

Nothing here is faked: this backend needs no privilege, so the tests encrypt and decrypt
real containers rather than assert against a recorded argv. That is the point of the
backend, and a mock would only re-state cryptid's assumptions back to it. What the mocks
that remain are for is failure injection — an interrupted close is not something the tools
will do on request.
"""

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptid import age, generations, vault
from cryptid.home import Home

PASSPHRASE = "morning tide, seven crows"
REPLACEMENT = "seven crows, morning tide"


@unittest.skipUnless(shutil.which("age"), "the pinned `age` is not on PATH")
class Backed(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.home = Home(Path(directory.name) / "home")
        self.home.create()
        self.vault = age.AgeTarball(self.home)

    def with_material(self) -> Path:
        """An initialized, open vault holding one secret file."""
        self.vault.init(PASSPHRASE)
        self.vault.open(PASSPHRASE)

        secret = self.home.private / "sub" / "key"
        secret.parent.mkdir(mode=0o700)
        secret.write_text("material")
        secret.chmod(0o600)

        return secret

    def existing_container(self, data: bytes = b"age") -> Path:
        """A published generation, hand-built rather than through `init`."""
        with generations.stage(self.home.vault_directory) as staging:
            (staging.path / self.vault.filename).write_bytes(data)
        return self.vault.container


class Registration(Backed):
    def test_the_provider_name_selects_the_backend(self):
        chosen = vault.backend("age-tarball", self.home)

        self.assertIsInstance(chosen, age.AgeTarball)
        self.assertEqual(chosen.provider, "age-tarball")


class Lifecycle(Backed):
    def test_a_new_vault_is_an_encrypted_empty_tarball(self):
        self.vault.init(PASSPHRASE)

        self.assertTrue(self.vault.container.exists())
        self.assertTrue(self.vault.container.read_bytes().startswith(b"age-encryption"))
        self.assertFalse(self.vault.status().is_open)

    def test_init_never_overwrites_an_existing_container(self):
        self.existing_container(b"age")

        with self.assertRaises(vault.VaultError):
            self.vault.init(PASSPHRASE)

        self.assertEqual(self.vault.container.read_bytes(), b"age")

    def test_material_survives_a_close_and_reopen_with_its_modes(self):
        self.with_material()
        self.vault.close()

        self.assertFalse(self.home.private.exists())

        self.vault.open(PASSPHRASE)
        restored = self.home.private / "sub" / "key"

        self.assertEqual(restored.read_text(), "material")
        self.assertEqual(restored.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.home.private.stat().st_mode & 0o777, 0o700)

    def test_open_does_not_restore_world_readable_permissions_from_archive(self):
        secret = self.with_material()
        self.home.private.chmod(0o755)
        secret.parent.chmod(0o755)
        secret.chmod(0o644)
        self.vault.close()

        self.vault.open(PASSPHRASE)
        self.assertEqual(self.home.private.stat().st_mode & 0o777, 0o700)
        self.assertEqual(secret.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(secret.stat().st_mode & 0o777, 0o600)

    def test_interrupted_extraction_never_exposes_private_as_an_open_vault(self):
        self.with_material()
        self.vault.close()

        def interrupt(contents):
            self.assertEqual((contents / "sub" / "key").read_text(), "material")
            self.assertFalse(self.vault.status().is_open)
            self.assertEqual(list(self.home.root.rglob("*.tar")), [])
            raise vault.VaultError("extraction interrupted")

        with (
            patch.object(self.vault, "restrict", side_effect=interrupt),
            self.assertRaisesRegex(vault.VaultError, "extraction interrupted"),
        ):
            self.vault.open(PASSPHRASE)
        self.assertFalse(self.home.private.exists())
        self.assertEqual(self.vault.status().warnings, ())

    def test_status_warns_about_potential_plaintext_staging_after_a_crash(self):
        stale = self.home.root / ".vault-work.interrupted"
        stale.mkdir()

        status = self.vault.status()
        self.assertFalse(status.is_open)
        self.assertIn(f"may contain plaintext at {stale}", status.describe())

    def test_opening_a_vault_that_does_not_exist_is_refused(self):
        with self.assertRaises(vault.VaultError):
            self.vault.open(PASSPHRASE)

    def test_opening_an_open_vault_is_refused(self):
        self.with_material()

        with self.assertRaises(vault.VaultError):
            self.vault.open(PASSPHRASE)

    def test_close_on_a_closed_vault_does_nothing(self):
        self.vault.init(PASSPHRASE)
        before = self.vault.container.read_bytes()

        self.vault.close()

        self.assertEqual(self.vault.container.read_bytes(), before)


class Passphrases(Backed):
    def test_a_passphrase_never_reaches_argv(self):
        seen: list[list[str]] = []

        def record(argv, **kwargs):
            seen.append(argv)
            return original(argv, **kwargs)

        original = age.subprocess.Popen
        with patch("cryptid.age.subprocess.Popen", record):
            self.with_material()
            self.vault.close()
            self.vault.rekey(PASSPHRASE, REPLACEMENT)

        self.assertTrue(seen)
        for argv in seen:
            self.assertNotIn(PASSPHRASE, argv)
            self.assertNotIn(REPLACEMENT, argv)

    def test_a_wrong_passphrase_opens_nothing_and_leaves_no_private(self):
        self.vault.init(PASSPHRASE)

        with self.assertRaises(vault.VaultError):
            self.vault.open("not the passphrase")

        self.assertFalse(self.home.private.exists())
        self.assertFalse(self.vault.status().is_open)

    def test_invalid_passphrases_do_not_create_a_container(self):
        for invalid in ("", "two\nlines", "erase\x7f", "interrupt\x03", "λ" * 2048):
            with self.subTest(invalid=invalid), self.assertRaises(vault.VaultError):
                self.vault.init(invalid)
            self.assertEqual(self.vault.generations, [])

    def test_a_corrupt_container_says_so_rather_than_extracting(self):
        self.existing_container(b"not an age file")

        with self.assertRaises(vault.VaultError):
            self.vault.open(PASSPHRASE)

        self.assertFalse(self.home.private.exists())


class Rekey(Backed):
    def test_rekey_replaces_the_passphrase_without_touching_the_contents(self):
        self.with_material()
        self.vault.close()

        self.vault.rekey(PASSPHRASE, REPLACEMENT)

        with self.assertRaises(vault.VaultError):
            self.vault.open(PASSPHRASE)

        self.vault.open(REPLACEMENT)
        self.assertEqual((self.home.private / "sub" / "key").read_text(), "material")

    def test_rekeying_an_open_vault_is_refused(self):
        self.with_material()

        with self.assertRaises(vault.VaultError):
            self.vault.rekey(PASSPHRASE, REPLACEMENT)

    def test_rekeying_a_vault_that_does_not_exist_is_refused(self):
        with self.assertRaises(vault.VaultError):
            self.vault.rekey(PASSPHRASE, REPLACEMENT)


class Retention(Backed):
    def test_missing_new_publication_preserves_plaintext(self):
        secret = self.with_material()

        def lose_publication():
            self.vault.container.unlink()

        with patch.object(self.vault, "collect", side_effect=lose_publication):
            with self.assertRaisesRegex(vault.VaultError, "working state retained"):
                self.vault.close()
        self.assertEqual(secret.read_text(), "material")
        self.vault.close()
        self.vault.open(PASSPHRASE)
        self.assertEqual((self.home.private / "sub" / "key").read_text(), "material")

    def test_close_reopen_and_rekey_survive_clock_rollback_with_retention_one(self):
        self.vault.retain = 1
        with patch.object(generations, "now", return_value="20250901T120000"):
            secret = self.with_material()
        secret.write_text("newest material")
        with patch.object(generations, "now", return_value="20250714T093000"):
            self.vault.close()
            self.vault.rekey(PASSPHRASE, REPLACEMENT)
        self.assertEqual(self.vault.generation.number, 3)
        self.assertEqual(len(self.vault.generations), 1)
        self.vault.open(REPLACEMENT)
        self.assertEqual(
            (self.home.private / "sub" / "key").read_text(), "newest material"
        )

    def test_collect_prunes_past_retain_keeping_the_current_generation(self):
        self.vault.retain = 2
        self.vault.init(PASSPHRASE)
        self.vault.rekey(PASSPHRASE, "second")
        self.vault.rekey("second", "third")

        kept = self.vault.generations
        self.assertEqual([generation.number for generation in kept], [2, 3])
        self.assertEqual(self.vault.generation.number, 3)


class Interruption(Backed):
    def test_close_with_a_corrupt_new_archive_preserves_plaintext_and_history(self):
        secret = self.with_material()
        previous = self.vault.container
        before = previous.read_bytes()
        original = self.vault.age

        def corrupt_encryption(argv, passphrase, prompts, **kwargs):
            original(argv, passphrase, prompts, **kwargs)
            if "--passphrase" in argv:
                self.assertEqual(list(self.home.root.rglob("*.tar")), [])
                sealed = Path(argv[argv.index("-o") + 1])
                payload = sealed.read_bytes()
                sealed.write_bytes(payload[:-1] + bytes([payload[-1] ^ 1]))

        with patch.object(self.vault, "age", side_effect=corrupt_encryption):
            with self.assertRaises(vault.VaultError):
                self.vault.close()

        self.assertEqual(self.vault.container, previous)
        self.assertEqual(previous.read_bytes(), before)
        self.assertEqual(secret.read_text(), "material")

    def test_fresh_process_cannot_change_the_passphrase_by_closing(self):
        secret = self.with_material()
        previous = self.vault.container

        for mistyped in ("", "morning tide, six crows"):
            with (
                self.subTest(mistyped=mistyped),
                patch.dict(os.environ, {}, clear=True),
            ):
                fresh = age.AgeTarball(self.home, prompt=lambda _: mistyped)
                with self.assertRaises(vault.VaultError):
                    fresh.close()
                self.assertEqual(fresh.container, previous)
                self.assertEqual(secret.read_text(), "material")

    def test_an_interrupted_close_leaves_the_previous_container_intact(self):
        self.with_material()
        before = self.vault.container.read_bytes()

        # The machine dies somewhere between tarring and committing the result.
        with patch.object(age.AgeTarball, "age", side_effect=OSError("power cut")):
            with self.assertRaises(OSError):
                self.vault.close()

        self.assertEqual(self.vault.container.read_bytes(), before)
        self.assertTrue((self.home.private / "sub" / "key").exists())
        self.assertTrue(self.vault.status().is_open)

    def test_an_interrupted_close_leaves_no_plaintext_tarball_behind(self):
        self.with_material()

        with patch.object(age.AgeTarball, "age", side_effect=OSError("power cut")):
            with self.assertRaises(OSError):
                self.vault.close()

        self.assertEqual(
            sorted(path.name for path in self.home.root.iterdir()),
            ["private", "public", "schema", "vault"],
        )

    def test_a_close_the_process_did_not_open_prompts_rather_than_refusing(self):
        self.with_material()
        stranger = age.AgeTarball(self.home, prompt=lambda _: PASSPHRASE)

        stranger.close()

        self.assertFalse(self.home.private.exists())
        self.vault.open(PASSPHRASE)
        self.assertEqual((self.home.private / "sub" / "key").read_text(), "material")

    def test_a_close_the_process_did_not_open_reads_the_environment_first(self):
        self.with_material()
        stranger = age.AgeTarball(
            self.home, prompt=lambda _: self.fail("the prompt should not run")
        )

        with patch.dict(os.environ, {vault.PASSPHRASE_ENV: PASSPHRASE}):
            stranger.close()

        self.vault.open(PASSPHRASE)
        self.assertEqual((self.home.private / "sub" / "key").read_text(), "material")

    def test_a_close_with_an_empty_environment_variable_is_refused_by_name(self):
        self.with_material()
        stranger = age.AgeTarball(
            self.home, prompt=lambda _: self.fail("the prompt should not run")
        )

        with patch.dict(os.environ, {vault.PASSPHRASE_ENV: ""}):
            with self.assertRaises(vault.VaultError) as refusal:
                stranger.close()

        self.assertIn(vault.PASSPHRASE_ENV, str(refusal.exception))
        self.assertTrue((self.home.private / "sub" / "key").exists())


class ControllingTerminal(Backed):
    def test_encrypt_and_decrypt_do_not_prompt_on_the_inherited_terminal(self):
        import pty
        import signal
        import time

        plain = self.home.root / "plain"
        sealed = self.home.root / "sealed"
        opened = self.home.root / "opened"
        plain.write_text("disposable terminal regression")
        pid, master = pty.fork()
        if pid == 0:
            try:
                self.vault.age(
                    ["age", "-p", "-o", str(sealed), str(plain)], PASSPHRASE, 2
                )
                self.vault.age(
                    ["age", "-d", "-o", str(opened), str(sealed)], PASSPHRASE, 1
                )
                os._exit(0 if opened.read_bytes() == plain.read_bytes() else 3)
            except BaseException:
                os._exit(2)
        exited = False
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                child, status = os.waitpid(pid, os.WNOHANG)
                if child:
                    exited = True
                    self.assertEqual(os.waitstatus_to_exitcode(status), 0)
                    break
                time.sleep(0.05)
            self.assertTrue(exited, "age hung with an inherited controlling terminal")
        finally:
            if not exited:
                os.killpg(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            os.close(master)

    def test_encrypt_rejects_passphrase_exceeding_two_prompt_pty_buffer(self):
        with self.assertRaisesRegex(vault.VaultError, "too long"):
            self.vault.age(["age", "-p"], "x" * 2048, 2)

    def test_early_age_exit_reports_age_stderr_rather_than_eio(self):
        missing_parent = self.home.root / "no-such-dir" / "out.age"
        plain = self.home.root / "plain"
        plain.write_text("data")
        with self.assertRaises(vault.VaultError) as raised:
            self.vault.age(
                ["age", "-p", "-o", str(missing_parent), str(plain)],
                "x" * 1000,
                2,
            )
        self.assertNotIn("Input/output error", str(raised.exception))
