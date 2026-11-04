"""Safety state through the simulator's protocol boundary, never a physical token."""

import unittest
from threading import Event, Thread
from unittest.mock import Mock

import cbor2

from test_hardware_double_reader import (
    Card,
    _ctap,
    _pin_request,
    _pin_token,
    _select_ctap,
)


class Safety(unittest.TestCase):
    def setUp(self):
        self.card = Card()
        _select_ctap(self.card)
        self.make = {
            1: b"x" * 32,
            2: {"id": "ssh:test"},
            3: {"id": b"test"},
            4: [{"alg": -8, "type": "public-key"}],
            7: {"rk": True},
        }

    def request_pin(self, pin=b"wrong", **kwargs):
        request, _ = _pin_request(self.card, pin, **kwargs)
        return _ctap(self.card, 6, request)[0]

    def test_reset_clears_credentials_and_pin_then_set_pin_authorizes_enrollment(self):
        _pin_token(self.card)
        self.assertEqual(_ctap(self.card, 1, self.make)[0], 0)
        self.assertEqual(self.card.handle(b"\x80\x10\x00\x00\x01\x07"), b"\0\x90\0")
        self.assertFalse(self.card.ctap.credentials)
        info = self.card.handle(b"\x80\x10\x00\x00\x01\x04")
        self.assertFalse(cbor2.loads(info[1:-2])[4]["clientPin"])
        self.assertEqual(self.request_pin(), 0x35)
        self.assertEqual(self.request_pin(subcommand=3, new_pin=b"654321"), 0)
        self.assertEqual(len(_pin_token(self.card, b"654321")), 32)
        self.assertEqual(_ctap(self.card, 1, self.make)[0], 0)
        self.assertEqual(len(self.card.ctap.credentials), 1)

    def test_retry_budget_persists_across_applet_switches_and_power_cycles(self):
        self.assertEqual(_ctap(self.card, 1, self.make)[0], 0)
        for remaining in range(7, -1, -1):
            expected = (
                0x32 if remaining == 0 else (0x34 if remaining in (5, 2) else 0x31)
            )
            self.assertEqual(self.request_pin(), expected)
            self.assertEqual(
                cbor2.loads(_ctap(self.card, 6, {1: 1, 2: 1})[1:-2])[3], remaining
            )
            self.assertEqual(len(self.card.ctap.credentials), 1)
            self.card.ctap.deselect()
            if remaining in (5, 2):
                self.assertEqual(self.request_pin(b"123456"), 0x34)
                self.card.ctap.power_cycle()
        self.card.ctap.power_cycle()
        self.assertEqual(self.request_pin(b"123456"), 0x32)

    def test_change_pin_invalidates_the_old_pin_without_deleting_credentials(self):
        self.assertEqual(_ctap(self.card, 1, self.make)[0], 0)
        self.assertEqual(
            self.request_pin(b"123456", subcommand=4, new_pin=b"654321"), 0
        )
        self.assertEqual(self.request_pin(b"123456"), 0x31)
        self.assertEqual(len(_pin_token(self.card, b"654321")), 32)
        self.assertEqual(self.card.ctap.retries, 8)
        self.assertEqual(len(self.card.ctap.credentials), 1)

    def test_cancelled_or_absent_touch_does_not_create_another_credential(self):
        for status in (b"\x2d", b"\x2f"):
            self.card.ctap.presence = Mock(return_value=status)
            self.assertEqual(_ctap(self.card, 1, self.make)[0:1], status)
            self.assertFalse(self.card.ctap.credentials)
        self.card.ctap.presence = Mock(return_value=None)
        self.assertEqual(_ctap(self.card, 1, self.make)[0], 0)
        self.card.ctap.presence = Mock(return_value=b"\x2d")
        self.assertEqual(_ctap(self.card, 2, {1: "ssh:test", 2: b"y" * 32})[0], 0x2D)
        self.assertEqual(len(self.card.ctap.credentials), 1)
        self.assertEqual(self.card.ctap.sign_count, 0)

    def test_delayed_presence_does_not_publish_a_credential_before_acceptance(self):
        waiting, accepted = Event(), Event()

        def presence():
            waiting.set()
            return None if accepted.wait(2) else b"\x2f"

        self.card.ctap.presence = presence
        results = []
        worker = Thread(target=lambda: results.append(_ctap(self.card, 1, self.make)))
        worker.start()
        try:
            self.assertTrue(waiting.wait(1))
            self.assertFalse(self.card.ctap.credentials)
        finally:
            accepted.set()
            worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results[0][0], 0)
        self.assertEqual(len(self.card.ctap.credentials), 1)
