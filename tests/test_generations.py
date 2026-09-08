"""The generation store, including the test the layout has to pass to be worth anything.

The hand-writable invariant is the acceptance test, not a slogan: a generation built with
`mkdir` and a text editor has to read back as cryptid's own. If that test is awkward to
write, the layout is wrong, so it is written here in the crudest way available.
"""

import tempfile
import unittest
from pathlib import Path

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

    def test_the_newest_write_timestamp_is_current(self):
        self.build("20250714T093000")
        newest = self.build("20250901T120000")

        self.assertEqual(generations.current(self.artifact), newest)

    def test_numbers_survive_collection_of_the_generations_that_held_them(self):
        # The directory is the record, so a number lives as long as the highest one on
        # disk does. Retention only ever takes from the old end, which is what keeps
        # "assigned once, never reused" true without a counter file to desync.
        for index in range(1, 4):
            self.build(f"202507{index:02d}T093000")

        for stale in generations.prunable(self.artifact, "public", keep=1):
            for path in stale.path.iterdir():
                path.unlink()
            stale.path.rmdir()

        self.assertEqual(generations.next_number(self.artifact), 4)

    def test_a_directory_that_is_not_a_generation_is_left_alone(self):
        self.build("20250714T093000")
        (self.artifact / "notes").mkdir()

        self.assertEqual(len(generations.read(self.artifact)), 1)


class AtomicCommit(Store):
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
        # never actually created (ADR-0011).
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


class Retention(Store):
    def populate(self, count: int) -> None:
        for index in range(1, count + 1):
            self.build(f"202507{index:02d}T093000")

    def test_secret_material_is_never_collected_unprompted(self):
        self.populate(9)

        self.assertEqual(generations.prunable(self.artifact, "secret"), [])

    def test_public_artifacts_keep_the_newest_generations(self):
        self.populate(9)

        kept = [
            generation.name
            for generation in generations.read(self.artifact)
            if generation not in generations.prunable(self.artifact, "public", keep=5)
        ]

        self.assertEqual(len(kept), 5)
        self.assertEqual(kept[-1], "20250709T093000@9")

    def test_a_pinned_generation_survives_its_age(self):
        self.populate(9)

        prunable = generations.prunable(self.artifact, "public", keep=5, pinned=[1])

        self.assertNotIn(1, [generation.number for generation in prunable])

    def test_retention_never_takes_the_current_generation(self):
        self.populate(3)

        with self.assertRaises(Refused):
            generations.prunable(self.artifact, "public", keep=0)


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
