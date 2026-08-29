"""ADR-0036/ADR-0073: the settings block's two knobs, in isolation from any plugin.

`verify.leveled` and `verify.failed` are pure functions over `Finding` objects, so unlike
`test_verify.py` (which needs a real `sq` and a real app home to exercise the three-way
diff itself) these need neither -- only synthetic findings, the same shape `check()` would
have produced.
"""

import unittest

from cryptid.verify import Finding, Level, failed, leveled


def finding(level: Level, name: str = "declared-exists") -> Finding:
    return Finding(level, "target", "a message", name)


class Leveled(unittest.TestCase):
    def test_unmentioned_name_passes_through(self):
        original = finding(Level.WARNING, "stale-landing")
        self.assertEqual(leveled([original], {}), [original])

    def test_off_drops_the_finding(self):
        self.assertEqual(
            leveled(
                [finding(Level.WARNING, "stale-landing")], {"stale-landing": "off"}
            ),
            [],
        )

    def test_override_replaces_the_level_only(self):
        [result] = leveled(
            [finding(Level.WARNING, "stale-landing")], {"stale-landing": "error"}
        )
        self.assertEqual(result.level, Level.PROBLEM)
        self.assertEqual(result.name, "stale-landing")
        self.assertEqual(result.message, "a message")

    def test_override_is_by_name_not_by_level(self):
        # A WARNING named `stale-landing` is untouched by an override that names a
        # different diagnostic entirely.
        original = finding(Level.WARNING, "stale-landing")
        self.assertEqual(leveled([original], {"declared-exists": "error"}), [original])


class Failed(unittest.TestCase):
    def test_problem_always_fails(self):
        self.assertTrue(failed([finding(Level.PROBLEM)]))
        self.assertTrue(failed([finding(Level.PROBLEM)], warnings_as_errors=True))

    def test_warning_fails_only_when_promoted(self):
        self.assertFalse(failed([finding(Level.WARNING)]))
        self.assertTrue(failed([finding(Level.WARNING)], warnings_as_errors=True))

    def test_ok_never_fails(self):
        self.assertFalse(failed([finding(Level.OK)], warnings_as_errors=True))

    def test_promotion_composes_with_the_off_override(self):
        # `off` still drops the finding even under `--werror`; promotion has nothing left
        # to promote once the per-name override has removed it (ADR-0073 before ADR-0036).
        findings = leveled([finding(Level.WARNING)], {"declared-exists": "off"})
        self.assertFalse(failed(findings, warnings_as_errors=True))


if __name__ == "__main__":
    unittest.main()
