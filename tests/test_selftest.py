"""The three-way reporting contract: only a `fail` fails the run.

A missing token has to stay an operational condition rather than a broken toolchain, or
`selftest` cannot be in the failure path of every generative `apply` without making
hardware mandatory everywhere.
"""

import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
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


class OctCardList(unittest.TestCase):
    def test_counts_card_identifiers_not_json_fields(self):
        with patch.object(
            selftest,
            "run",
            return_value=SimpleNamespace(
                stdout=b'{"schema_version":"0.11.0","idents":["card1"]}'
            ),
        ):
            self.assertIn(
                "1 OpenPGP card", selftest.check_oct_card_list(Path("unused"))
            )

    def test_empty_is_unreachable_but_invalid_shape_is_a_failure(self):
        cases = (
            (b'{"schema_version":"0.11.0","idents":[]}', selftest.Unreachable),
            (b'{"schema_version":"0.11.0"}', selftest.Failed),
            (b'{"idents":"card1"}', selftest.Failed),
            (b'{"idents":[42]}', selftest.Failed),
        )
        for payload, error in cases:
            with (
                self.subTest(payload=payload),
                patch.object(
                    selftest, "run", return_value=SimpleNamespace(stdout=payload)
                ),
                self.assertRaises(error),
            ):
                selftest.check_oct_card_list(Path("unused"))

    def test_oct_output_version_matches_exact_token_not_substring(self):
        with (
            patch.object(
                selftest,
                "run",
                return_value=SimpleNamespace(stdout=b"10.11.0\n0.11.0-beta\n"),
            ),
            self.assertRaises(selftest.Failed),
        ):
            selftest.check_oct_output_version(Path("unused"))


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


class PostQuantumSelftests(unittest.TestCase):
    def test_mlkem768_keygen_fails_on_unexpected_der_shapes(self):
        from cryptid.plugin_age import piv_hybrid

        with (
            patch.object(
                selftest, "run", return_value=SimpleNamespace(stdout=b"bad-priv")
            ),
            self.assertRaisesRegex(selftest.Failed, "seed-only DER changed shape"),
        ):
            selftest.check_age_mlkem768_keygen(Path("unused"))

        good_priv = (
            piv_hybrid.MLKEM768_PRIVATE_PREFIX
            + b"\x11" * piv_hybrid.MLKEM768_SEED_BYTES
        )
        with (
            patch.object(
                selftest,
                "run",
                side_effect=[
                    SimpleNamespace(stdout=good_priv),
                    SimpleNamespace(stdout=b"bad-pub"),
                ],
            ),
            self.assertRaisesRegex(selftest.Failed, "SPKI DER changed shape"),
        ):
            selftest.check_age_mlkem768_keygen(Path("unused"))

    def test_ssh_postquantum_fails_on_bad_public_prefix_or_verify_rejection(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with (
                patch.object(
                    selftest,
                    "run",
                    side_effect=[
                        SimpleNamespace(stdout=b""),
                        SimpleNamespace(stdout=b"ssh-ed25519 AAAA\n"),
                    ],
                ),
                self.assertRaisesRegex(
                    selftest.Failed, "unexpected shape for an mldsa44-ed25519"
                ),
            ):
                selftest.check_ssh_keygen_postquantum(work)

            with (
                patch.object(
                    selftest,
                    "run",
                    side_effect=[
                        SimpleNamespace(stdout=b""),
                        SimpleNamespace(stdout=b"ssh-mldsa44-ed25519 AAAA\n"),
                        SimpleNamespace(stdout=b"-----BEGIN SSH SIGNATURE-----\n"),
                    ],
                ),
                patch.object(
                    selftest.subprocess,
                    "run",
                    return_value=SimpleNamespace(returncode=1, stderr=b"bad sig"),
                ),
                self.assertRaisesRegex(
                    selftest.Failed, "rejected an mldsa44-ed25519 signature"
                ),
            ):
                selftest.check_ssh_keygen_postquantum(work)
