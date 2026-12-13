"""The vault interface, and LUKS driven without root or a real device.

Two things are worth pinning here and neither needs a kernel. First, the passphrase never
appears in argv and never carries a trailing newline, because `--key-file -` takes the
bytes as typed and a stray newline silently produces key material no interactive prompt
will ever reproduce. Second, the verb set is the same five for every backend, since that
is the whole reason the interface exists.
"""

import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from cryptid import generations, luks, vault
from cryptid.home import Home

NATIVE_RUN = subprocess.run


class Machine:
    """A fake kernel: what is attached, what is mounted, what the tools were told."""

    def __init__(self, root: Path):
        self.root = root
        self.mapper_dir = root / "dev"
        self.mounts = root / "mounts"
        self.mapper_dir.mkdir()
        self.mounts.write_text("")
        self.calls: list[tuple[list[str], bytes | None]] = []

    def run(self, argv, input=None, capture_output=False):
        self.calls.append((argv, input))

        match argv:
            case ["cryptsetup", "open", "--test-passphrase", *_]:
                pass
            case ["cryptsetup", "open", *rest]:
                (self.mapper_dir / rest[-1]).write_text(rest[-2])
            case ["cryptsetup", "close", name]:
                (self.mapper_dir / name).unlink()
            case ["mount", source, target]:

                def escape(value):
                    return (
                        value.replace("\\", r"\134")
                        .replace(" ", r"\040")
                        .replace("\t", r"\011")
                    )

                self.mounts.write_text(
                    f"{escape(source)} {escape(target)} ext4 rw 0 0\n"
                )
            case ["umount", _]:
                self.mounts.write_text("")

        return subprocess.CompletedProcess(argv, 0, b"", b"")

    def argv(self, verb: str) -> list[str]:
        for argv, _ in self.calls:
            if verb in argv:
                return argv
        raise AssertionError(f"nothing invoked {verb}: {self.calls}")

    def stdin(self, verb: str) -> bytes | None:
        for argv, given in self.calls:
            if verb in argv:
                return given
        raise AssertionError(f"nothing invoked {verb}: {self.calls}")


class Backed(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

        self.home = Home(self.root / "home")
        self.home.create()

        self.machine = Machine(self.root)
        self.vault = luks.Luks(self.home)
        patcher = patch.object(
            luks.Luks,
            "mapping_backing",
            lambda backend: Path(backend.device.read_text()),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

        for target, replacement in (
            ("MAPPER_DIR", self.machine.mapper_dir),
            ("MOUNTS", self.machine.mounts),
        ):
            patcher = patch.object(luks, target, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

        for target, replacement in (
            ("subprocess.run", self.machine.run),
            ("os.geteuid", lambda: 0),
        ):
            patcher = patch(f"cryptid.luks.{target}", replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def existing_container(self, data: bytes = b"LUKS") -> Path:
        """A published generation, hand-built rather than through `init`."""
        with generations.stage(self.home.vault_directory) as staging:
            (staging.path / self.vault.filename).write_bytes(data)
        return self.vault.container


class Interface(unittest.TestCase):
    VERBS = frozenset({"init", "open", "close", "status", "rekey"})

    def test_kernel_loop_backing_is_required_for_ownership(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            backend = luks.Luks(Home(root / "home"))
            loop = root / "0:0" / "slaves" / "loop7" / "loop"
            loop.mkdir(parents=True)
            (loop / "backing_file").write_text(str(backend.working) + "\n")
            with (
                patch.object(luks, "SYS_DEV_BLOCK", root),
                patch.object(Path, "stat", return_value=SimpleNamespace(st_rdev=0)),
            ):
                self.assertEqual(backend.mapping_backing(), backend.working)
                (loop / "backing_file").unlink()
                with self.assertRaisesRegex(vault.VaultError, "ownership"):
                    backend.mapping_backing()

    def test_every_backend_answers_exactly_five_verbs(self):
        self.assertEqual(
            vault.Vault.__abstractmethods__ - {"recovery"},
            self.VERBS,
        )

    def test_recovery_is_required_of_every_backend_without_being_a_verb(self):
        # `recovery` performs nothing on the vault, so it is not one of the five. It is
        # abstract anyway: a backend that cannot say how a person opens its container by
        # hand fails the recovery floor, and this is what stops one shipping by omission.
        self.assertIn("recovery", vault.Vault.__abstractmethods__)
        self.assertNotIn("recovery", self.VERBS)

    def test_destroy_is_not_a_verb(self):
        self.assertFalse(hasattr(vault.Vault, "destroy"))

    def test_an_unimplemented_provider_says_so(self):
        with self.assertRaises(vault.VaultError):
            vault.backend("tomb", Home(Path("/nonexistent")))

    def test_the_provider_name_selects_the_backend(self):
        chosen = vault.backend("luks", Home(Path("/nonexistent")))

        self.assertIsInstance(chosen, luks.Luks)
        self.assertEqual(chosen.provider, "luks")


class EnvironmentPassphrase(unittest.TestCase):
    """`vault_passphrase`/`with_vault_passphrase`, in isolation from any backend."""

    def prompt(self, text):
        self.prompted.append(text)
        return "typed"

    def setUp(self):
        self.prompted: list[str] = []

    def test_unset_falls_through_to_the_prompt(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(vault.vault_passphrase(self.prompt, "text: "), "typed")

        self.assertEqual(self.prompted, ["text: "])

    def test_new_interactive_passphrase_requires_a_match(self):
        for confirmation in ("typed", "typo"):
            with self.subTest(confirmation=confirmation):
                prompt = Mock(side_effect=["typed", confirmation])
                with patch.dict(os.environ, {}, clear=True):
                    if confirmation == "typed":
                        self.assertEqual(
                            vault.vault_passphrase(prompt, "new: ", confirm=True),
                            "typed",
                        )
                    else:
                        with self.assertRaisesRegex(vault.VaultError, "do not match"):
                            vault.vault_passphrase(prompt, "new: ", confirm=True)
                self.assertEqual(prompt.call_count, 2)

    def test_empty_and_control_character_input_is_refused(self):
        for value in ("", "two\nlines", "erase\x7f", "interrupt\x03"):
            with self.subTest(value=value), patch.dict(os.environ, {}, clear=True):
                with self.assertRaises(vault.VaultError):
                    vault.vault_passphrase(lambda _: value, "text: ")

    def test_set_is_used_without_prompting(self):
        with patch.dict(os.environ, {vault.PASSPHRASE_ENV: "exported"}):
            self.assertEqual(
                vault.vault_passphrase(self.prompt, "text: ", confirm=True), "exported"
            )

        self.assertEqual(self.prompted, [])

    def test_set_but_empty_is_refused_by_name(self):
        with patch.dict(os.environ, {vault.PASSPHRASE_ENV: ""}):
            with self.assertRaises(vault.VaultError) as refusal:
                vault.vault_passphrase(self.prompt, "text: ")

        self.assertIn(vault.PASSPHRASE_ENV, str(refusal.exception))
        self.assertEqual(self.prompted, [])

    def test_with_action_names_the_variable_when_the_action_rejects_it(self):
        def refuse(passphrase):
            raise vault.VaultError("nope")

        with patch.dict(os.environ, {vault.PASSPHRASE_ENV: "exported"}):
            with self.assertRaises(vault.VaultError) as refusal:
                vault.with_vault_passphrase(refuse, self.prompt, "text: ")

        self.assertIn(vault.PASSPHRASE_ENV, str(refusal.exception))
        self.assertIn("nope", str(refusal.exception))

    def test_with_action_does_not_name_the_variable_for_a_typed_passphrase(self):
        def refuse(passphrase):
            raise vault.VaultError("nope")

        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(vault.VaultError) as refusal:
                vault.with_vault_passphrase(refuse, self.prompt, "text: ")

        self.assertNotIn(vault.PASSPHRASE_ENV, str(refusal.exception))


class Passphrases(Backed):
    def test_a_passphrase_never_reaches_argv(self):
        self.vault.init("hunter2")
        self.vault.open("hunter2")
        self.vault.close()
        self.vault.rekey("hunter2", "correct horse")

        for argv, _ in self.machine.calls:
            self.assertNotIn("hunter2", argv)
            self.assertNotIn("correct horse", argv)

    def test_a_passphrase_carries_no_trailing_newline(self):
        self.existing_container()
        self.vault.open("hunter2")

        self.assertEqual(self.machine.stdin("open"), b"hunter2")

    def test_no_path_accepts_a_keyfile(self):
        self.vault.init("hunter2")
        self.vault.open("hunter2")

        for argv, _ in self.machine.calls:
            for flag in ("--key-file", "--keyfile"):
                if flag in argv:
                    self.assertEqual(argv[argv.index(flag) + 1], "-")

    def test_rekey_sends_the_old_passphrase_then_the_new_one(self):
        self.existing_container()
        self.vault.rekey("hunter2", "correct horse")

        self.assertEqual(self.machine.stdin("luksChangeKey"), b"hunter2\ncorrect horse")

    def test_invalid_passphrases_never_reach_cryptsetup(self):
        for invalid in ("", "two\nlines", "cr\r"):
            with self.subTest(invalid=invalid), self.assertRaises(vault.VaultError):
                self.vault.init(invalid)
        current = self.existing_container()
        for invalid in ("", "two\nlines", "cr\r"):
            for action in (
                lambda: self.vault.open(invalid),
                lambda: self.vault.attach(current, invalid),
                lambda: self.vault.rekey("hunter2", invalid),
            ):
                with self.subTest(invalid=invalid), self.assertRaises(vault.VaultError):
                    action()
        self.assertEqual(self.machine.calls, [])


class Lifecycle(Backed):
    def test_open_enforces_privacy_even_for_a_legacy_root(self):
        self.existing_container()
        self.home.root.chmod(0o755)
        old = os.umask(0)
        try:
            self.vault.open("pass")
        finally:
            os.umask(old)
        self.assertEqual(self.home.root.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.home.private.stat().st_mode & 0o777, 0o700)

    def test_native_ext4_initialization_creates_a_private_filesystem_root(self):
        # A regular disposable file, never a mapped device or real mount.
        image = self.root / "ext4.img"
        with image.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024)
        NATIVE_RUN(
            ["mkfs.ext4", "-q", "-F", "-E", "root_perms=0700", str(image)], check=True
        )
        result = NATIVE_RUN(
            ["debugfs", "-R", "stat /", str(image)],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertRegex(result.stdout, r"Mode:\s+0700")

    def test_two_homes_have_distinct_stable_mapper_names(self):
        other = luks.Luks(Home(self.root / "other"))
        self.assertNotEqual(self.vault.mapper, other.mapper)
        self.assertEqual(self.vault.mapper, luks.Luks(self.home).mapper)

    def test_foreign_mapper_is_never_closed_or_formatted(self):
        self.vault.device.write_text(str(self.root / "foreign.img"))
        for action in (lambda: self.vault.init("pass"), self.vault.close):
            with self.assertRaises(vault.VaultError):
                action()
        self.assertEqual(self.machine.calls, [])
        self.existing_container()
        with self.assertRaises(vault.VaultError):
            self.vault.open("pass")
        self.assertEqual(self.machine.calls, [])
        self.assertTrue(self.vault.device.exists())

    def test_failed_attach_does_not_close_another_mapping(self):
        self.existing_container()

        def occupied(*args):
            self.vault.device.write_text(str(self.root / "foreign.img"))
            raise vault.VaultError("mapping raced with attach")

        with patch.object(self.vault, "attach", side_effect=occupied):
            with self.assertRaises(vault.VaultError):
                self.vault.open("pass")
        self.assertTrue(self.vault.device.exists())
        self.assertTrue(self.vault.working.exists())
        self.assertFalse(any("close" in argv for argv, _ in self.machine.calls))

    def test_mount_with_spaces_and_backslashes_is_recognized_and_closed(self):
        self.home = Home(self.root / "home with spaces\\and-backslash")
        self.home.create()
        self.vault = luks.Luks(self.home)
        self.existing_container()
        self.vault.open("pass")
        self.assertTrue(self.vault.status().is_open)
        self.vault.close()
        self.assertFalse(self.vault.is_mounted())

    def test_foreign_mount_is_never_unmounted(self):
        self.existing_container()
        self.vault.attach(self.vault.working, "pass")
        foreign = self.root / "foreign"
        foreign.touch()
        self.machine.mounts.write_text(f"{foreign} {self.home.private} ext4 rw 0 0\n")
        with self.assertRaisesRegex(vault.VaultError, "private mount"):
            self.vault.close()
        self.assertFalse(any("umount" in argv for argv, _ in self.machine.calls))

    def test_overmount_is_not_the_open_vault_and_close_does_not_unmount_it(self):
        self.existing_container()
        self.vault.open("pass")
        self.assertEqual(self.vault.working.stat().st_mode & 0o777, 0o600)
        owned_mount = self.machine.mounts.read_text()
        self.machine.mounts.write_text(
            owned_mount + f"tmpfs {self.home.private} tmpfs rw 0 0\n"
        )

        status = self.vault.status()
        self.assertFalse(status.is_open)
        self.assertTrue(any("foreign source" in warning for warning in status.warnings))
        with self.assertRaisesRegex(vault.VaultError, "private mount"):
            self.vault.close()
        self.assertFalse(any("umount" in argv for argv, _ in self.machine.calls))
        self.assertTrue(self.vault.device.exists())

    def test_close_removes_empty_working_directory(self):
        self.existing_container()
        self.vault.open("pass")
        self.vault.close()
        self.assertFalse(self.vault.working.parent.exists())

    def test_missing_container_file_raises_vault_error_on_lineage_check(self):
        self.existing_container()
        self.vault.open("pass")
        vault.record_lineage(self.home, self.vault)
        self.vault.container.unlink()
        with self.assertRaisesRegex(vault.VaultError, "cannot read vault container"):
            vault.validate_lineage(self.home, self.vault)

    def test_init_creates_a_container_and_leaves_it_closed(self):
        self.vault.init("hunter2")

        self.assertTrue(self.vault.container.exists())
        self.assertIn("luksFormat", self.machine.argv("luksFormat"))
        self.assertIn("mkfs.ext4", self.machine.argv("mkfs.ext4"))
        self.assertFalse(self.vault.status().is_open)

    def test_init_never_overwrites_an_existing_container(self):
        self.existing_container()

        with self.assertRaises(vault.VaultError):
            self.vault.init("hunter2")

        self.assertEqual(self.vault.container.read_bytes(), b"LUKS")

    def test_a_failed_init_leaves_no_half_made_vault(self):
        def refuse(argv, input=None, capture_output=False):
            if "mkfs.ext4" in argv:
                return subprocess.CompletedProcess(argv, 1, b"", b"no space")
            return self.machine.run(argv, input, capture_output)

        with patch("cryptid.luks.subprocess.run", refuse):
            with self.assertRaises(vault.VaultError):
                self.vault.init("hunter2")

        self.assertIsNone(self.vault.generation)
        self.assertFalse(self.vault.device.exists())

    def test_open_makes_private_available(self):
        self.existing_container()
        self.vault.open("hunter2")

        status = self.vault.status()
        self.assertTrue(status.is_open)
        self.assertEqual(status.private, self.home.private)
        self.assertTrue(self.home.vault_is_open)

    def test_opening_a_vault_that_does_not_exist_is_refused(self):
        with self.assertRaises(vault.VaultError):
            self.vault.open("hunter2")

    def test_opening_an_open_vault_is_refused(self):
        self.existing_container()
        self.vault.open("hunter2")

        with self.assertRaises(vault.VaultError):
            self.vault.open("hunter2")

    def test_failed_mount_leaves_no_mountpoint_or_unchanged_working_image(self):
        previous = self.existing_container()

        def refuse(argv, input=None, capture_output=False):
            if argv[0] == "mount":
                return subprocess.CompletedProcess(argv, 1, b"", b"no")
            return self.machine.run(argv, input, capture_output)

        with patch("cryptid.luks.subprocess.run", refuse):
            with self.assertRaises(vault.VaultError):
                self.vault.open("hunter2")

        self.assertFalse(self.vault.device.exists())
        self.assertFalse(self.home.vault_is_open)
        self.assertIsNone(self.vault.status().pending)
        self.vault.close()
        self.assertEqual(self.vault.container, previous)

    def test_wrong_passphrase_leaves_no_working_image_and_retry_opens(self):
        previous = self.existing_container()

        def refuse(argv, input=None, capture_output=False):
            if argv[:2] == ["cryptsetup", "open"] and input == b"wrong":
                return subprocess.CompletedProcess(argv, 2, b"", b"wrong passphrase")
            return self.machine.run(argv, input, capture_output)

        with patch("cryptid.luks.subprocess.run", refuse):
            with self.assertRaisesRegex(vault.VaultError, "wrong passphrase"):
                self.vault.open("wrong")
            self.assertIsNone(self.vault.status().pending)
            self.vault.close()
            self.assertEqual(self.vault.container, previous)
            self.vault.open("correct")
        self.assertTrue(self.vault.status().is_open)

    def test_existing_unmounted_private_tree_is_not_hidden_by_a_mount(self):
        self.existing_container()
        self.home.private.mkdir()
        material = self.home.private / "material"
        material.write_text("keep")

        with self.assertRaisesRegex(vault.VaultError, "without a vault mount"):
            self.vault.open("pass")
        self.assertEqual(self.machine.calls, [])
        self.assertEqual(material.read_text(), "keep")

    def test_close_leaves_nothing_decrypted(self):
        self.existing_container()
        self.vault.open("hunter2")
        self.vault.close()

        self.assertFalse(self.vault.device.exists())
        self.assertFalse(self.vault.is_mounted())
        self.assertFalse(self.home.private.exists())
        self.assertFalse(self.vault.status().is_open)

    def test_close_says_so_when_teardown_did_not_take(self):
        self.existing_container()
        self.vault.open("hunter2")

        def ignore(argv, input=None, capture_output=False):
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        with patch("cryptid.luks.subprocess.run", ignore):
            with self.assertRaises(vault.VaultError):
                self.vault.close()

    def test_close_tears_down_a_vault_left_attached_but_unmounted(self):
        self.existing_container()
        self.vault.attach(self.vault.working, "hunter2")

        self.vault.close()

        self.assertFalse(self.vault.device.exists())

    def test_close_on_a_closed_vault_does_nothing(self):
        self.vault.close()

        self.assertEqual(self.machine.calls, [])

    def test_a_retry_still_publishes_a_working_copy_left_from_a_crashed_close(self):
        """A close that tore down the kernel state but crashed before publishing leaves
        only `working` behind -- a retry has to reach `publish` on it rather than no-op
        because nothing is mounted or attached any more (the early-return guard used to
        check only the kernel state, not `working`)."""
        self.existing_container()
        self.vault.open("hunter2")
        before = len(self.vault.generations)

        # As if an earlier `close` got this far and then the process died.
        self.machine.mounts.write_text("")
        (self.machine.mapper_dir / self.vault.mapper).unlink()
        self.home.private.rmdir()

        self.vault.close()

        self.assertEqual(len(self.vault.generations), before + 1)
        self.assertFalse(self.vault.working.exists())

    def test_failed_close_refuses_open_and_rekey_until_publication_completes(self):
        self.existing_container(b"old")
        self.vault.open("hunter2")
        self.vault.working.write_bytes(b"new secrets")
        with patch.object(
            self.vault, "publish", side_effect=vault.VaultError("disk full")
        ):
            with self.assertRaises(vault.VaultError):
                self.vault.close()

        calls = len(self.machine.calls)
        for action in (
            lambda: self.vault.open("hunter2"),
            lambda: self.vault.rekey("hunter2", "replacement"),
        ):
            with self.assertRaisesRegex(vault.VaultError, "close"):
                action()
            self.assertEqual(self.vault.working.read_bytes(), b"new secrets")
            self.assertEqual(self.vault.container.read_bytes(), b"old")
        self.assertEqual(len(self.machine.calls), calls)
        self.assertIn("pending publication", self.vault.status().describe())

        self.vault.close()
        self.assertEqual(self.vault.container.read_bytes(), b"new secrets")
        self.vault.open("hunter2")
        self.assertEqual(self.vault.working.read_bytes(), b"new secrets")

    def test_failed_mount_preserves_working_image_for_explicit_close(self):
        self.existing_container(b"old")

        def refuse(argv, input=None, capture_output=False):
            if argv[0] == "mount":
                self.vault.working.write_bytes(b"possibly changed")
                return subprocess.CompletedProcess(argv, 1, b"", b"interrupted")
            return self.machine.run(argv, input, capture_output)

        with patch("cryptid.luks.subprocess.run", refuse):
            with self.assertRaises(vault.VaultError):
                self.vault.open("hunter2")
        self.assertEqual(self.vault.working.read_bytes(), b"possibly changed")
        with self.assertRaises(vault.VaultError):
            self.vault.open("hunter2")
        from cryptid import cli, manifest

        with (
            patch("cryptid.cli.Manifest.read", return_value=manifest.Manifest({})),
            patch("cryptid.cli.open_vault", return_value=self.vault),
        ):
            self.assertEqual(cli.run_vault(self.home, "close"), 0)
        self.assertEqual(self.vault.container.read_bytes(), b"possibly changed")

    def test_attached_unmounted_state_refuses_rekey(self):
        self.existing_container()
        self.vault.attach(self.vault.working, "hunter2")
        self.assertIn("attached but unmounted", self.vault.status().describe())
        with self.assertRaises(vault.VaultError):
            self.vault.rekey("hunter2", "replacement")

    def test_a_vault_opened_by_one_instance_closes_from_another(self):
        """LUKS needs no remembered secret, so this was never broken — pinned so the age
        backend's catching up has a same-shaped test on both backends."""
        self.existing_container()
        self.vault.open("hunter2")

        stranger = luks.Luks(self.home)
        stranger.close()

        self.assertFalse(self.vault.device.exists())
        self.assertFalse(self.home.vault_is_open)


class Retention(Backed):
    def test_missing_new_publication_preserves_working_image(self):
        self.existing_container(b"old")
        self.vault.open("hunter2")
        self.vault.working.write_bytes(b"new secrets")

        def lose_publication():
            self.vault.container.unlink()

        with patch.object(self.vault, "collect", side_effect=lose_publication):
            with self.assertRaisesRegex(vault.VaultError, "working state retained"):
                self.vault.close()
        self.assertEqual(self.vault.working.read_bytes(), b"new secrets")
        self.vault.close()
        self.vault.open("hunter2")
        self.assertEqual(self.vault.working.read_bytes(), b"new secrets")

    def test_close_and_rekey_keep_latest_material_after_clock_rollback(self):
        self.vault.retain = 1
        with patch.object(generations, "now", return_value="20250901T120000"):
            self.existing_container(b"old")
        self.vault.open("hunter2")
        self.vault.working.write_bytes(b"new secrets")
        with patch.object(generations, "now", return_value="20250714T093000"):
            self.vault.close()
            self.vault.rekey("hunter2", "replacement")
        self.assertEqual(self.vault.generation.number, 3)
        self.assertEqual(self.vault.container.read_bytes(), b"new secrets")
        self.assertEqual(len(self.vault.generations), 1)
        self.vault.open("replacement")
        self.assertEqual(self.vault.working.read_bytes(), b"new secrets")

    def test_collect_prunes_past_retain_keeping_the_current_generation(self):
        self.vault.retain = 2
        self.vault.init("hunter2")
        self.vault.rekey("hunter2", "second")
        self.vault.rekey("second", "third")

        kept = self.vault.generations
        self.assertEqual([generation.number for generation in kept], [2, 3])
        self.assertEqual(self.vault.generation.number, 3)


class Root(Backed):
    def test_the_root_requirement_is_stated_rather_than_hit_as_eperm(self):
        self.existing_container()

        with patch("cryptid.luks.os.geteuid", lambda: 1000):
            with self.assertRaises(vault.VaultError) as refusal:
                self.vault.open("hunter2")

        self.assertIn("root", str(refusal.exception))


class Reporting(Backed):
    def test_status_reads_the_machine_rather_than_remembering(self):
        self.existing_container()
        self.vault.open("hunter2")

        # Something outside cryptid unmounts it. Status has to notice.
        self.machine.mounts.write_text("")

        self.assertFalse(self.vault.status().is_open)

    def test_status_describes_itself_in_one_line(self):
        self.existing_container()

        self.assertIn("closed", self.vault.status().describe())

        self.vault.open("hunter2")
        self.assertIn("open at", self.vault.status().describe())


class Lineage(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Home(Path(directory.name))
        self.home.create()
        self.home.private.mkdir()

        with generations.stage(self.home.vault_directory) as staging:
            (staging.path / "vault.fake").write_bytes(b"encrypted")

        published = generations.current(self.home.vault_directory)
        self.container = SimpleNamespace(
            filename="vault.fake",
            generation=published,
            generations=generations.read(self.home.vault_directory),
            container=published.path / "vault.fake",
        )

    def test_recorded_lineage_validates_its_source_artifact(self):
        vault.record_lineage(self.home, self.container)
        vault.validate_lineage(self.home, self.container)

    def test_changed_source_artifact_refuses_the_private_tree(self):
        vault.record_lineage(self.home, self.container)
        self.container.container.write_bytes(b"different encrypted artifact")
        with self.assertRaises(vault.VaultError):
            vault.validate_lineage(self.home, self.container)

    def test_missing_lineage_refuses_the_private_tree(self):
        with self.assertRaises(vault.VaultError):
            vault.validate_lineage(self.home, self.container)

    def publish(self, data: bytes = b"a later encrypted artifact") -> None:
        """A second (or third) generation, with `self.container` following it as
        `current()` would -- what a real backend looks like after another `close`."""
        with generations.stage(self.home.vault_directory) as staging:
            (staging.path / "vault.fake").write_bytes(data)

        self.container.generation = generations.current(self.home.vault_directory)
        self.container.generations = generations.read(self.home.vault_directory)
        self.container.container = self.container.generation.path / "vault.fake"

    def test_a_hand_edited_manifest_refuses_the_private_tree(self):
        # Users may edit the manifest themselves; garbled JSON is a distinct refusal
        # from a missing file (OSError) or a well-formed but wrong claim (digest/name).
        vault.record_lineage(self.home, self.container)
        vault.lineage_path(self.home).write_text("not json")

        with self.assertRaises(vault.VaultError):
            vault.validate_lineage(self.home, self.container)

    def test_stale_lineage_refuses_the_private_tree(self):
        # `private/` was opened against generation 1, and the vault has moved on since --
        # exactly the staleness `close` must never seal over.
        vault.record_lineage(self.home, self.container)
        self.publish()

        with self.assertRaises(vault.VaultError):
            vault.validate_lineage(self.home, self.container)

    def test_a_pruned_source_generation_refuses_the_private_tree(self):
        vault.record_lineage(self.home, self.container)
        pruned = self.container.generation
        self.publish()
        shutil.rmtree(pruned.path)
        # A real `Vault.generations` reads the filesystem on every access; this fake's
        # is a snapshot, so it is refreshed by hand to match what collection just did.
        self.container.generations = generations.read(self.home.vault_directory)

        with self.assertRaises(vault.VaultError):
            vault.validate_lineage(self.home, self.container)

    def test_adopt_makes_a_divergent_tree_authoritative(self):
        # `vault adopt` is `record_lineage` called again, over whatever the tree
        # currently claims -- unmarked, stale, or hand-edited alike.
        self.publish()
        vault.record_lineage(self.home, self.container)
        vault.validate_lineage(self.home, self.container)
        self.assertEqual(vault.lineage_path(self.home).stat().st_mode & 0o777, 0o600)

    def test_pruning_failure_after_publish_does_not_abort_close_cleanup(self):
        from cryptid.age import AgeTarball

        with tempfile.TemporaryDirectory() as directory:
            home = Home(Path(directory))
            home.create()
            container = AgeTarball(home)
            container.retain = 1
            container.init("passphrase")
            container.open("passphrase")
            with patch.object(container, "collect", side_effect=OSError("locked")):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    container.close()
            self.assertFalse(home.private.exists())
            self.assertIn("could not prune old vault generations", stderr.getvalue())
