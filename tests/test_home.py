"""The layout invariants: cryptid owns two path levels, and secrets need the vault.

Path placement is derived from an artifact's class and type rather than declared,
so the interesting cases are the ones the layout refuses: a name that escapes
its box, and secret material written while `private/` is not there to hold it.
"""

import multiprocessing
import tempfile
import unittest
from pathlib import Path

from cryptid.home import Home, Refused, artifact_name, payload_filename


class PayloadFilenames(unittest.TestCase):
    def test_ordinary_payloads_include_json_and_spaces(self):
        for name in ("recipients.txt", "my keys.json", "token.env"):
            self.assertEqual(payload_filename(name), name)

    def test_every_materialization_writer_refuses_paths_and_reserved_names(self):
        from cryptid.plugin_age.group import group_apply as age
        from cryptid.plugin_pgp.group import group_apply as pgp
        from cryptid.plugin_ssh.group import group_apply as ssh
        from cryptid.plugin_yubikey.verbs import materialization_apply as yubikey

        for apply in (age, pgp, ssh, yubikey):
            for name in (
                "",
                ".",
                "..",
                "/tmp/escaped",
                "../escaped",
                "a/b",
                "a\\b",
                "metadata",
                ".staging",
                ".pending",
                "inputs.json",
                "a\0b",
            ):
                with self.subTest(plugin=apply.__module__, name=name):
                    with self.assertRaisesRegex(Refused, "single nonreserved filename"):
                        apply({"target": {"attributes": {"output": name}}})


def hold_mutation_lock(root, ready, release):
    with Home(root).mutate():
        ready.set()
        release.wait()


class Layout(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.home = Home(self.root)
        self.home.create()

    def open_vault(self):
        self.home.private.mkdir()

    def test_create_leaves_private_to_the_vault(self):
        self.assertTrue(self.home.schema.is_dir())
        self.assertTrue(self.home.public.is_dir())
        self.assertFalse(self.home.private.exists())
        self.assertFalse(self.home.vault_is_open)

    def test_symlinked_private_is_not_treated_as_an_open_vault(self):
        target = self.root / "elsewhere"
        target.mkdir(mode=0o700)
        self.home.private.symlink_to(target)
        self.assertFalse(self.home.vault_is_open)

    def test_create_does_not_write_to_an_external_schema_location(self):
        selected = self.root / "config" / "generated.nix"
        home = Home(self.root / "other-state", schema_path=selected)

        home.create()

        self.assertEqual(home.schema_file, selected)
        self.assertTrue(home.public.is_dir())
        self.assertFalse(home.schema.exists())
        self.assertFalse(selected.parent.exists())

    def test_class_picks_the_tree_and_type_picks_the_box(self):
        self.open_vault()

        self.assertEqual(
            self.home.artifact("public", "pgp", "alice/card-sign"),
            self.root / "public/pgp/alice/card-sign",
        )
        self.assertEqual(
            self.home.artifact("secret", "age", "alice/laptop-age"),
            self.root / "private/age/alice/laptop-age",
        )

    def test_secret_material_outside_an_open_vault_is_refused(self):
        with self.assertRaises(Refused):
            self.home.box("secret", "pgp")

        self.open_vault()
        self.assertEqual(self.home.box("secret", "pgp"), self.root / "private/pgp")

    def test_public_placement_does_not_need_the_vault(self):
        self.assertEqual(self.home.box("public", "pgp"), self.root / "public/pgp")

    def test_unknown_class_is_refused(self):
        with self.assertRaises(Refused):
            self.home.tree("private")

    def test_a_second_mutation_is_refused_while_one_holds_the_lock(self):
        with self.home.mutate():
            with self.assertRaises(Refused):
                with self.home.mutate():
                    pass

    def test_a_competing_process_is_refused_while_the_lock_is_held(self):
        ready = multiprocessing.Event()
        release = multiprocessing.Event()
        process = multiprocessing.Process(
            target=hold_mutation_lock, args=(self.root, ready, release)
        )
        process.start()
        self.addCleanup(process.join)
        self.assertTrue(ready.wait(timeout=5))
        with self.assertRaises(Refused):
            with self.home.mutate():
                pass
        release.set()


class Names(unittest.TestCase):
    def test_slashes_are_nesting_and_nothing_more(self):
        self.assertEqual(artifact_name("alice/card-sign"), ("alice", "card-sign"))

    def test_a_name_may_not_escape_its_box(self):
        for name in ("", "..", "alice/../../etc", "alice//card", "alice/"):
            with self.subTest(name=name), self.assertRaises(Refused):
                artifact_name(name)

    def test_a_name_may_not_enter_a_reserved_or_unusable_segment(self):
        for name in (
            "alice/current/card",
            "alice/.pending",
            "thing/metadata",
            "alice\\card",
            "a\0b",
        ):
            with self.subTest(name=name), self.assertRaises(Refused):
                artifact_name(name)

    def test_a_name_may_not_collide_with_generation_syntax(self):
        with self.assertRaises(Refused):
            artifact_name("alice/card-sign@2")
