"""Unit tests for the shared internal plugin I/O helpers."""

import os
import tempfile
import unittest
from pathlib import Path

from cryptid import _plugin_io


class _Refused(Exception):
    pass


def _pipe_with(data: bytes) -> int:
    read_fd, write_fd = os.pipe()
    os.write(write_fd, data)
    os.close(write_fd)
    return read_fd


class ReadSecretFdTest(unittest.TestCase):
    def test_reads_valid_utf8_and_closes_descriptor(self) -> None:
        fd = _pipe_with(b"123456")
        self.assertEqual(_plugin_io.read_secret_fd(fd, _Refused), "123456")
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_rejects_invalid_utf8_and_closes_descriptor(self) -> None:
        fd = _pipe_with(b"\xff\xfe")
        with self.assertRaisesRegex(_Refused, "valid UTF-8"):
            _plugin_io.read_secret_fd(fd, _Refused)
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_rejects_newlines_and_control_characters_by_default(self) -> None:
        for bad in (b"123\n456", b"123\r456", b"123\x00456", b"123\x1b456"):
            with self.subTest(bad=bad):
                fd = _pipe_with(bad)
                with self.assertRaisesRegex(_Refused, "control character"):
                    _plugin_io.read_secret_fd(fd, _Refused)

    def test_request_secret_refuses_missing_key(self) -> None:
        with self.assertRaisesRegex(_Refused, "token.piv.pin"):
            _plugin_io.read_request_secret({"secrets": {}}, "token.piv.pin", _Refused)


class StdinTransportTest(unittest.TestCase):
    def test_rejects_embedded_line_breaks_before_running(self) -> None:
        called = False

        def runner(_argv: list[str], _payload: bytes) -> str:
            nonlocal called
            called = True
            return ""

        for bad in ("a\nb", "a\rb", "a\x00b"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(_Refused, "newlines"):
                    _plugin_io.run_stdin(runner, ["ykman"], ["ok", bad], _Refused)
        self.assertFalse(called)

    def test_redacts_secret_lines_from_failure_message(self) -> None:
        def runner(_argv: list[str], _payload: bytes) -> str:
            raise _Refused("ykman failed: bad pin supersecret123 and super")

        with self.assertRaises(_Refused) as raised:
            _plugin_io.run_stdin(
                runner, ["ykman"], ["super", "supersecret123"], _Refused
            )
        message = str(raised.exception)
        self.assertNotIn("supersecret123", message)
        self.assertNotIn("super", message)
        self.assertIn("[redacted]", message)


class JsonRecordTest(unittest.TestCase):
    def test_round_trip_atomic_write_and_read(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "record.json"
            _plugin_io.write_json_record(target, {"b": 2, "a": 1})
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(
                _plugin_io.read_json_record(target, _Refused), {"a": 1, "b": 2}
            )

    def test_refuses_corrupt_json_non_object_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            corrupt = root / "corrupt.json"
            corrupt.write_text("{not-json")
            with self.assertRaisesRegex(_Refused, "corrupt"):
                _plugin_io.read_json_record(corrupt, _Refused)

            non_object = root / "list.json"
            non_object.write_text("[1, 2]")
            with self.assertRaisesRegex(_Refused, "JSON object"):
                _plugin_io.read_json_record(non_object, _Refused)

            real = root / "real.json"
            real.write_text("{}")
            link = root / "link.json"
            link.symlink_to(real)
            with self.assertRaisesRegex(_Refused, "symlink"):
                _plugin_io.read_json_record(link, _Refused)

            self.assertIsNone(
                _plugin_io.read_json_record(root / "absent.json", _Refused)
            )
            with self.assertRaisesRegex(_Refused, "missing"):
                _plugin_io.read_json_record(
                    root / "absent.json", _Refused, optional=False
                )


class WrapperTest(unittest.TestCase):
    def test_translates_artifact_errors(self) -> None:
        schema = {
            "landings": {
                "cred/card": {
                    "credential": "cred",
                    "recipe": "generate-on-card",
                    "artifacts": {"public": {}},
                }
            }
        }
        self.assertEqual(
            _plugin_io.credential_artifact_name(schema, "cred", "public", _Refused),
            "cred/card",
        )
        with self.assertRaises(_Refused):
            _plugin_io.credential_artifact_name(schema, "cred", "secret", _Refused)


if __name__ == "__main__":
    unittest.main()
