"""The three-way reporting contract: only a `fail` fails the run (ADR-0018).

A missing token has to stay an operational condition rather than a broken toolchain, or
`selftest` cannot be in the failure path of every generative `apply` without making
hardware mandatory everywhere.
"""

import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptid import selftest


def raises(error: Exception):
    def check(_: Path) -> str:
        raise error

    return check


class ThreeWayReporting(unittest.TestCase):
    def statuses(self, checks: dict) -> dict[str, selftest.Status]:
        with patch.dict(selftest.CHECKS, checks, clear=True):
            results = selftest.run_checks(Path("unused"))
        return {result.name: result.status for result in results}

    def test_each_outcome_maps_to_its_status(self):
        self.assertEqual(
            self.statuses(
                {
                    "ok": lambda _: "fine",
                    "broken": raises(selftest.Failed("tool changed")),
                    "absent": raises(selftest.Unreachable("no token")),
                }
            ),
            {
                "ok": selftest.Status.PASS,
                "broken": selftest.Status.FAIL,
                "absent": selftest.Status.UNREACHABLE,
            },
        )

    def test_one_check_failing_does_not_stop_the_rest(self):
        statuses = self.statuses(
            {"broken": raises(selftest.Failed("tool changed")), "ok": lambda _: "fine"}
        )
        self.assertEqual(statuses["ok"], selftest.Status.PASS)


class ExitStatus(unittest.TestCase):
    def exit_code(self, checks: dict) -> int:
        with (
            patch.dict(selftest.CHECKS, checks, clear=True),
            redirect_stdout(io.StringIO()),
        ):
            return selftest.main()

    def test_unreachable_alone_succeeds(self):
        self.assertEqual(
            self.exit_code({"absent": raises(selftest.Unreachable("no token"))}), 0
        )

    def test_any_failure_fails_the_run(self):
        self.assertEqual(
            self.exit_code(
                {
                    "ok": lambda _: "fine",
                    "broken": raises(selftest.Failed("tool changed")),
                }
            ),
            1,
        )
