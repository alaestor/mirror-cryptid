"""Device binding tests use synthetic inventory and sysfs, never attached hardware."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptid.plugin_ssh import binding
from cryptid.plugin_ssh.errors import Refused


class Binding(unittest.TestCase):
    def test_multiple_authenticators_refuse_before_reading_any_serial(self):
        with (
            patch.object(
                binding, "paths", return_value=["/dev/hidraw0", "/dev/hidraw1"]
            ),
            patch.object(binding, "usb_serial") as read,
            self.assertRaisesRegex(Refused, "exactly one"),
        ):
            binding.resolve("12345678")
        read.assert_not_called()

    def test_wrong_serial_refuses_before_enrollment(self):
        with (
            patch.object(binding, "paths", return_value=["/dev/hidraw0"]),
            patch.object(binding, "usb_serial", return_value="87654321"),
            self.assertRaisesRegex(Refused, "not declared"),
        ):
            binding.resolve("12345678")

    def test_reads_serial_from_the_selected_hid_devices_usb_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            usb = root / "usb"
            usb.mkdir()
            (usb / "idVendor").write_text("1050\n")
            (usb / "serial").write_text("12345678\n")
            node = usb / "interface" / "hid"
            node.mkdir(parents=True)
            hidraw = root / "class" / "hidraw0"
            hidraw.mkdir(parents=True)
            (hidraw / "device").symlink_to(node)
            with (
                patch.object(binding, "HIDRAW", root / "class"),
                patch.object(
                    binding.tool,
                    "run",
                    return_value=b"/dev/hidraw0: vendor=0x1050, product=0x0407 (Yubico)\n",
                ),
            ):
                self.assertEqual(binding.resolve("12345678"), "/dev/hidraw0")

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
            self.assertEqual(binding.resolve("12345678"), "pcsc://slot0")
        read.assert_called_once_with("pcsc://slot0")
