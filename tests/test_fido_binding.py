"""Device binding tests use synthetic inventory and connections, never hardware."""

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from cryptid.plugin_ssh import binding
from cryptid.plugin_ssh.errors import Refused


class Binding(unittest.TestCase):
    def test_multiple_authenticators_refuse_before_reading_any_serial(self):
        with (
            patch.object(
                binding, "paths", return_value=["/dev/hidraw0", "/dev/hidraw1"]
            ),
            patch.object(binding, "hid_serial") as read,
            self.assertRaisesRegex(Refused, "exactly one"),
        ):
            binding.resolve("12345678")
        read.assert_not_called()

    def test_no_authenticator_refuses_before_reading_a_serial(self):
        with (
            patch.object(binding, "paths", return_value=[]),
            patch.object(binding, "hid_serial") as read,
            self.assertRaisesRegex(Refused, "found 0"),
        ):
            binding.resolve("12345678")
        read.assert_not_called()

    def test_wrong_serial_refuses_before_enrollment(self):
        with (
            patch.object(binding, "paths", return_value=["/dev/hidraw0"]),
            patch.object(binding, "hid_serial", return_value="87654321"),
            self.assertRaisesRegex(Refused, "not declared"),
        ):
            binding.resolve("12345678")

    def test_unrecognized_inventory_fails_closed(self):
        with (
            patch.object(
                binding.tool, "run", return_value=b"unexpected inventory output\n"
            ),
            self.assertRaisesRegex(Refused, "unrecognized"),
        ):
            binding.resolve("12345678")

    def test_pcsc_binding_uses_the_declared_reader_serial(self):
        with (
            patch.object(binding, "paths", return_value=["pcsc://slot0"]),
            patch.object(binding, "pcsc_serial", return_value="12345678") as read,
        ):
            self.assertEqual(binding.resolve("0012345678"), "pcsc://slot0")
        read.assert_called_once_with("pcsc://slot0")

    def test_missing_pcsc_serial_is_not_a_string_identity(self):
        reader = MagicMock()
        with (
            patch("ykman.pcsc.list_readers", return_value=[reader]),
            patch("ykman.pcsc.ScardYubiKeyDevice"),
            patch("ykman.pcsc.ScardSmartCardConnection"),
            patch(
                "yubikit.support.read_info", return_value=SimpleNamespace(serial=None)
            ),
            self.assertRaisesRegex(Refused, "does not report a serial"),
        ):
            binding.pcsc_serial("pcsc://slot0")


class HidBinding(unittest.TestCase):
    def setUp(self):
        self.device = MagicMock(fingerprint="/dev/hidraw0", pid=0x0407)
        self.connection = (
            self.device.open_connection.return_value.__enter__.return_value
        )
        inventory = patch("ykman.hid.list_ctap_devices", return_value=[self.device])
        self.inventory = inventory.start()
        self.addCleanup(inventory.stop)
        info = patch(
            "yubikit.support.read_info", return_value=SimpleNamespace(serial=12345678)
        )
        self.info = info.start()
        self.addCleanup(info.stop)
        paths = patch.object(binding, "paths", return_value=["/dev/hidraw0"])
        paths.start()
        self.addCleanup(paths.stop)

    def test_reads_management_serial_on_exact_selected_fido_path(self):
        from yubikit.core.fido import FidoConnection

        other = MagicMock(fingerprint="/dev/hidraw1")
        self.inventory.return_value = [other, self.device]

        self.assertEqual(binding.resolve("12345678"), "/dev/hidraw0")

        other.open_connection.assert_not_called()
        self.device.open_connection.assert_called_once_with(FidoConnection)
        self.info.assert_called_once_with(self.connection, 0x0407)
        self.device.open_connection.return_value.__exit__.assert_called_once()

    def test_no_matching_yubikey_refuses_without_reading_another_device(self):
        self.device.fingerprint = "/dev/hidraw1"

        with self.assertRaisesRegex(Refused, "selected FIDO path"):
            binding.resolve("12345678")

        self.device.open_connection.assert_not_called()
        self.info.assert_not_called()

    def test_non_yubico_authenticator_refuses(self):
        self.inventory.return_value = []

        with self.assertRaisesRegex(Refused, "selected FIDO path"):
            binding.resolve("12345678")

        self.info.assert_not_called()

    def test_duplicate_path_refuses_before_opening(self):
        self.inventory.return_value = [self.device, self.device]

        with self.assertRaisesRegex(Refused, "selected FIDO path"):
            binding.resolve("12345678")

        self.device.open_connection.assert_not_called()

    def test_missing_management_serial_refuses(self):
        self.info.return_value.serial = None

        with self.assertRaisesRegex(Refused, "does not report a serial"):
            binding.resolve("12345678")

    def test_management_serial_mismatch_refuses(self):
        with self.assertRaisesRegex(Refused, "not declared"):
            binding.resolve("87654321")

    def test_management_read_failure_refuses_and_closes_connection(self):
        self.info.side_effect = OSError("management read failed")

        with self.assertRaisesRegex(Refused, "no enrollment authorized"):
            binding.resolve("12345678")

        self.device.open_connection.return_value.__exit__.assert_called_once()
