"""Native recovery commands remain usable without Cryptid."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from cryptid import generations
from cryptid.manual import generation_listing


class GenerationListing(unittest.TestCase):
    def test_native_order_matches_runtime_across_rollback_and_double_digits(self):
        with tempfile.TemporaryDirectory(prefix="recovery ' space.") as directory:
            box = Path(directory)
            for number in range(1, 13):
                timestamp = "20260101T000000" if number < 12 else "20250101T000000"
                (box / f"{timestamp}@{number}").mkdir()
            (box / "landing.json").write_text("{}")
            (box / "20260101T000001@13.staging").mkdir()
            command = generation_listing(box)
            result = subprocess.run(
                command.argv, capture_output=True, text=True, check=True
            )
            self.assertEqual(
                result.stdout.splitlines(),
                [generation.name for generation in generations.read(box)],
            )
