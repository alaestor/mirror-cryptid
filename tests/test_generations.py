"""The generation store, including the test the layout has to pass to be worth anything.

The hand-writable invariant is the acceptance test, not a slogan: a generation built with
`mkdir` and a text editor has to read back as cryptid's own. If that test is awkward to
write, the layout is wrong, so it is written here in the crudest way available.
"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptid import generations
from cryptid.home import Refused


class Store(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.artifact = Path(directory.name) / "public/pgp/alice/primary"

    def build(self, written: str, contents: str = "material") -> generations.Generation:
        with generations.stage(self.artifact, written=written) as staging:
            (staging.path / "cert.asc").write_text(contents)
        return staging.generation


class Naming(Store):
    def test_a_generation_carries_a_timestamp_and_a_number(self):
        generation = self.build("20250714T093000")

        self.assertEqual(generation.path.name, "20250714T093000@1")
        self.assertEqual(generation.number, 1)
        self.assertEqual(generation.written, "20250714T093000")

    def test_listing_sorts_chronologically_past_nine_generations(self):
        for index in range(1, 12):
            self.build(f"202507{index:02d}T093000")

        listed = [generation.name for generation in generations.read(self.artifact)]

        self.assertEqual(listed[-1], "20250711T093000@11")
        self.assertEqual(listed, sorted(path.name for path in self.artifact.iterdir()))

    def test_the_highest_publication_sequence_is_current(self):
        self.build("20250714T093000")
        newest = self.build("20250901T120000")

        self.assertEqual(generations.current(self.artifact), newest)

    def test_backward_and_equal_clocks_do_not_change_publication_order(self):
        first = self.build("20250901T120000", "old")
        second = self.build("20250714T093000", "new")
        third = self.build("20250714T093000", "newest")

        self.assertEqual(generations.read(self.artifact), [first, second, third])
        self.assertEqual(generations.current(self.artifact), third)
        self.assertEqual(generations.next_number(self.artifact), 4)

    def test_imported_history_with_duplicate_numbers_requires_resolution(self):
        self.build("20250901T120000")
        (self.artifact / "20250714T093000@1").mkdir()
        with self.assertRaisesRegex(Refused, "duplicate generation numbers"):
            generations.current(self.artifact)

    def test_a_directory_that_is_not_a_generation_is_left_alone(self):
        self.build("20250714T093000")
        (self.artifact / "notes").mkdir()

        self.assertEqual(len(generations.read(self.artifact)), 1)

    def test_a_symlink_named_like_a_generation_is_ignored(self):
        real = self.build("20250714T093000")
        (self.artifact / "20260101T000000@99").symlink_to(real.path)

        self.assertEqual(generations.read(self.artifact), [real])
        self.assertEqual(generations.current(self.artifact), real)

    def test_roles_reject_padded_names_empty_names_and_duplicates(self):
        from cryptid import roles

        with self.assertRaises(Refused):
            roles.render({" admin ": "123456"})
        with self.assertRaisesRegex(Refused, "empty role name"):
            roles.parse("=secret\n")
        with self.assertRaisesRegex(Refused, "duplicates role"):
            roles.parse("admin=111111\nadmin=222222\n")


class AtomicCommit(Store):
    def test_generation_modes_are_private_under_permissive_umask(self):
        old = os.umask(0)
        try:
            generation = self.build("20250714T093000")
        finally:
            os.umask(old)
        self.assertEqual(generation.path.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.artifact.stat().st_mode & 0o777, 0o700)
        self.assertEqual((generation.path / "cert.asc").stat().st_mode & 0o777, 0o600)

    def test_a_failed_generation_leaves_zero_trace(self):
        class Boom(Exception):
            pass

        with self.assertRaises(Boom):
            with generations.stage(self.artifact, written="20250714T093000") as staging:
                (staging.path / "cert.asc").write_text("half-written")
                raise Boom

        self.assertEqual(generations.read(self.artifact), [])
        # `self.artifact` itself is newly created by this first-ever `stage()` call, so a
        # failure has to unwind it along with everything under it — not merely empty it
        # out — or an operator would find directories on disk for a credential that was
        # never actually created.
        self.assertFalse(self.artifact.exists())

    def test_a_failure_on_a_later_generation_keeps_the_artifact_directory(self):
        # Unlike the first-ever generation, `self.artifact` here already exists from
        # `build()`'s own successful `stage()` — a later failure has nothing new to
        # unwind above the staging directory itself, so the box and its prior generation
        # survive untouched.
        class Boom(Exception):
            pass

        self.build("20250714T093000")

        with self.assertRaises(Boom):
            with generations.stage(self.artifact, written="20250715T093000") as staging:
                (staging.path / "cert.asc").write_text("half-written")
                raise Boom

        self.assertEqual(
            [generation.name for generation in generations.read(self.artifact)],
            ["20250714T093000@1"],
        )

    def test_a_failure_never_removes_an_ancestor_something_else_is_using(self):
        # The staging path's grandparent directory (`public/pgp`) is shared with a
        # sibling credential's own box, so a failed generation may only ever remove
        # ancestors it alone created, never one holding somebody else's material.
        class Boom(Exception):
            pass

        sibling = self.artifact.parent / "laptop"
        sibling.mkdir(parents=True)
        (sibling / "marker").write_text("not mine to remove")

        with self.assertRaises(Boom):
            with generations.stage(self.artifact, written="20250714T093000") as staging:
                (staging.path / "cert.asc").write_text("half-written")
                raise Boom

        self.assertFalse(self.artifact.exists())
        self.assertTrue((sibling / "marker").is_file())

    def test_nothing_exists_under_its_final_name_until_commit(self):
        with generations.stage(self.artifact, written="20250714T093000") as staging:
            self.assertEqual(generations.read(self.artifact), [])
            self.assertTrue(staging.path.name.endswith(generations.STAGING))

        self.assertEqual(len(generations.read(self.artifact)), 1)

    def test_retry_ignores_and_preserves_a_crashed_attempt(self):
        written = "20250714T093000"
        abandoned = self.artifact / f"{written}@1.staging"
        abandoned.mkdir(parents=True)
        (abandoned / "payload").write_text("unpublished")

        published = self.build(written)

        self.assertEqual(published.number, 1)
        self.assertEqual(generations.read(self.artifact), [published])
        self.assertEqual((abandoned / "payload").read_text(), "unpublished")

    def test_sync_failure_before_rename_does_not_publish(self):
        with (
            patch.object(generations, "_sync", side_effect=OSError("writeback failed")),
            self.assertRaisesRegex(OSError, "writeback failed"),
        ):
            self.build("20250714T093000")

        self.assertFalse(self.artifact.exists())

    def test_sync_failure_after_rename_reports_visible_generation(self):
        sync = generations._sync

        def fail_parent(path: Path):
            if path == self.artifact:
                raise OSError("writeback failed")
            sync(path)

        with (
            patch.object(generations, "_sync", side_effect=fail_parent),
            self.assertRaisesRegex(
                Refused, "published .* could not confirm its durability"
            ),
        ):
            self.build("20250714T093000", "retained")

        self.assertEqual(
            generations.current(self.artifact).primary().read_text(), "retained"
        )

    def test_committing_never_overwrites_a_predecessor(self):
        self.build("20250714T093000")

        with self.assertRaises(Refused):
            with generations.stage(self.artifact, written="20250714T093000") as staging:
                staging.number = 1
        self.assertFalse(staging.path.exists())


class MetadataFile(Store):
    def test_round_trip(self):
        written = generations.Metadata(created="20250714T093000", deployed="builder")

        self.assertEqual(generations.Metadata.parse(written.render()), written)

    def test_a_deployment_target_is_optional_and_absent_rather_than_empty(self):
        rendered = generations.Metadata(created="20250714T093000").render()

        self.assertEqual(rendered, "created: 20250714T093000\n")

    def test_an_unknown_field_is_refused_rather_than_ignored(self):
        with self.assertRaises(Refused):
            generations.Metadata.parse("created: 20250714T093000\nfingerprint: ABCD\n")

    def test_metadata_without_a_creation_timestamp_is_refused(self):
        with self.assertRaises(Refused):
            generations.Metadata.parse("deployed: builder\n")


class HandBuilt(unittest.TestCase):
    """`mkdir`, `cp`, and a text editor: the whole no-lock-in claim in one test."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.artifact = self.root / "public/pgp/alice/primary"

    def test_cryptid_reads_a_generation_a_person_wrote(self):
        by_hand = self.artifact / "20250714T093000@1"
        by_hand.mkdir(parents=True)
        (by_hand / "cert.asc").write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----\n")
        (by_hand / "metadata").write_text(
            "created: 20250714T093000\ndeployed: builder\n"
        )

        generation = generations.current(self.artifact)

        self.assertEqual(generation.name, "20250714T093000@1")
        self.assertEqual(generation.metadata().deployed, "builder")
        self.assertEqual([path.name for path in generation.files()], ["cert.asc"])

    def test_a_generation_cryptid_wrote_reads_back_the_same_way(self):
        with generations.stage(
            self.artifact,
            generations.Metadata(created="20250714T093000", deployed="builder"),
            written="20250714T093000",
        ) as staging:
            (staging.path / "cert.asc").write_text(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
            )

        self.assertEqual(
            (staging.generation.path / "metadata").read_text(),
            "created: 20250714T093000\ndeployed: builder\n",
        )


class Orphaned(unittest.TestCase):
    """`generations.orphaned` -- the gap a crash between a split-artifact `apply`'s two
    `commit()` calls can leave: a secret generation with no matching public one (T17)."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.secret = Path(directory.name) / "secret/age/alice"
        self.public = Path(directory.name) / "public/age/alice"

    def stage(self, artifact: Path, written: str) -> generations.Generation:
        with generations.stage(artifact, written=written) as staging:
            (staging.path / "material").write_text("x")
        return staging.generation

    def test_neither_half_existing_is_not_orphaned(self):
        self.assertIsNone(generations.orphaned(self.secret, self.public))

    def test_same_second_split_commit_does_not_match_an_older_pair(self):
        written = "20250101T000000"
        for box in (self.secret, self.public):
            with generations.stage(box, written=written, operation="first"):
                pass
        with generations.stage(
            self.secret, written=written, operation="second"
        ) as staged:
            pass
        self.assertEqual(
            generations.orphaned(self.secret, self.public), staged.generation
        )
        with generations.stage(self.public, written=written, operation="second"):
            pass
        self.assertIsNone(generations.orphaned(self.secret, self.public))

    def test_ambiguous_legacy_timestamp_is_not_a_publication_identity(self):
        written = "20250101T000000"
        self.stage(self.secret, written)
        self.stage(self.public, written)
        newest = self.stage(self.secret, written)
        self.assertEqual(generations.orphaned(self.secret, self.public), newest)

    def test_a_whole_pair_is_not_orphaned(self):
        self.stage(self.secret, "20250101T000000")
        self.stage(self.public, "20250101T000000")

        self.assertIsNone(generations.orphaned(self.secret, self.public))

    def test_a_secret_with_no_public_generation_at_all_is_orphaned(self):
        minted = self.stage(self.secret, "20250101T000000")

        self.assertEqual(generations.orphaned(self.secret, self.public), minted)

    def test_a_public_generation_from_an_earlier_minting_still_orphans_the_secret(self):
        # A previous, complete pair does not excuse a later secret whose own public half
        # never committed -- only a matching `written` counts as whole.
        self.stage(self.public, "20241231T000000")
        minted = self.stage(self.secret, "20250101T000000")

        self.assertEqual(generations.orphaned(self.secret, self.public), minted)
