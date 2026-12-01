#!/usr/bin/env python3
"""06's vpcd wire client: the."""

from __future__ import annotations

import argparse
import socket
import struct
import subprocess
import sys
import threading
import time

from responder import (
    CTAPApplet,
    CommandAPDU,
    ManagementApplet,
    OpenPGPApplet,
    OtpApplet,
    PIVApplet,
)
from responder.apdu import SW_INCORRECT_PARAMETERS, SW_INS_NOT_SUPPORTED, response

VPCD_HOST = "127.0.0.1"
VPCD_PORT = 35963

VPCD_CTRL_OFF = 0
VPCD_CTRL_ON = 1
VPCD_CTRL_RESET = 2
VPCD_CTRL_ATR = 4
_VPCD_CONTROL_VALUES = frozenset(
    {VPCD_CTRL_OFF, VPCD_CTRL_ON, VPCD_CTRL_RESET, VPCD_CTRL_ATR}
)

# Spec-valid ISO/IEC 7816-3 ATR, T=1: TS='3B' (direct convention), T0='88' (Y1 nibble
# '8' -> only TD1 is present -- ISO/IEC 7816-3 5.1.3's own bit order is TA/TB/TC/TD from
ATR = bytes(
    [0x3B, 0x88, 0x81, 0x01, 0x00, 0x73, 0x00, 0x00, 0x80, 0x05, 0x90, 0x00, 0x6E]
)

# AID prefixes/values, from the specs 05's applets are themselves verified against: the
# OpenPGP card 3.4 spec section 6 registers 'D2 76 00 01 24 01' as the RID+category, with
_OPENPGP_AID = bytes.fromhex("D27600012401")
_PIV_AID = bytes.fromhex("A000000308000010000100")
# Yubico's own registered RID+application for the YubiOTP applet, taken from
# `yubikit.core.smartcard.AID.OTP` -- there is no NIST/ISO spec for it, only the
_OTP_AID = bytes.fromhex("A0000005272001")
_MANAGEMENT_AID = bytes.fromhex("A000000527471117")
# FIDO Alliance CTAP2 over ISO 7816-4 / PC/SC application AID.
_CTAP_AID = bytes.fromhex("A0000006472F0001")


def _aid_matches(selected: bytes, registered: bytes) -> bool:
    return bool(selected) and (
        selected.startswith(registered) or registered.startswith(selected)
    )


SW_OK = (0x90, 0x00)
SW_FILE_NOT_FOUND = (0x6A, 0x82)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("vpcd closed the connection")
        buf += chunk
    return buf


def recv_frame(sock: socket.socket) -> bytes:
    (length,) = struct.unpack(">H", recv_exact(sock, 2))
    return recv_exact(sock, length) if length else b""


def send_frame(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(struct.pack(">H", len(payload)) + payload)


# The chunk size this double serves per short (non-extended) APDU, both for its own
# 'GET RESPONSE' replies and for how much of a chained incoming command it accepts per
_SHORT_APDU_CHUNK = 256

SW_MORE_DATA_AVAILABLE = 0x61


class Card:
    """One card's worth of state: both applets, and which one (if any) is currently."""

    def __init__(self) -> None:
        self.openpgp = OpenPGPApplet()
        self.piv = PIVApplet()
        self.otp = OtpApplet()
        self.ctap = CTAPApplet()
        self.management = ManagementApplet()
        self.selected: (
            OpenPGPApplet | PIVApplet | OtpApplet | CTAPApplet | ManagementApplet | None
        ) = None
        self._chain_header: tuple[int, int, int, int] | None = None
        self._chain_data = b""
        self._pending_response = b""
        self._pending_sw = b""

    def reset(self) -> None:
        self.openpgp.deselect()
        self.piv.deselect()
        self.otp.deselect()
        # VPCD resets the PC/SC session between clients, not the physical USB device.
        self.ctap.disconnect()
        self.selected = None
        self._chain_header = None
        self._chain_data = b""
        self._pending_response = b""
        self._pending_sw = b""

    def handle(self, raw: bytes) -> bytes:
        try:
            apdu = CommandAPDU.parse(raw)
        except ValueError:
            return response(b"", SW_INS_NOT_SUPPORTED)

        chain_header = (apdu.cla & ~0x10, apdu.ins, apdu.p1, apdu.p2)
        if apdu.cla & 0x10:
            # More blocks of a chained command follow -- buffer this block's data and
            if self._chain_header != chain_header:
                self._chain_header, self._chain_data = chain_header, b""
            self._chain_data += apdu.data
            return response(b"", SW_OK)
        if self._chain_header is not None and self._chain_header == chain_header:
            apdu = CommandAPDU(
                apdu.cla,
                apdu.ins,
                apdu.p1,
                apdu.p2,
                self._chain_data + apdu.data,
                apdu.le,
            )
        # Any command whose own (CLA-sans-chaining-bit, INS, P1, P2) doesn't match a
        self._chain_header, self._chain_data = None, b""

        if apdu.ins == 0xC0:
            return self._get_response(apdu)
        # Any other instruction abandons whatever a previous reply left unread -- a real
        self._pending_response = b""
        self._pending_sw = b""

        if apdu.ins == 0xA4 and apdu.p1 == 0x04:
            if self.selected is not None:
                self.selected.deselect()
            if _aid_matches(apdu.data, _OPENPGP_AID):
                self.selected = self.openpgp
                return response(b"", SW_OK)
            if _aid_matches(apdu.data, _PIV_AID):
                self.selected = self.piv
                # Like OTP and CTAP below, PIV's SELECT reply carries a body of its own --
                # the Application Property Template `scdaemon` reads to recognise the
                # applet at all.
                return response(self.piv.select_response(), SW_OK)
            if _aid_matches(apdu.data, _OTP_AID):
                self.selected = self.otp
                return response(self.otp.select_response(), SW_OK)
            if _aid_matches(apdu.data, _MANAGEMENT_AID):
                self.selected = self.management
                return response(self.management.select_response(), SW_OK)
            if _aid_matches(apdu.data, _CTAP_AID):
                self.selected = self.ctap
                return response(self.ctap.select_response(), SW_OK)
            self.selected = None
            return response(b"", SW_FILE_NOT_FOUND)
        if self.selected is None:
            return response(b"", SW_FILE_NOT_FOUND)
        return self._deliver(self.selected.handle(apdu))

    def _deliver(self, full: bytes) -> bytes:
        """`full` is a complete `response()` (data plus its trailing 2-byte SW). Anything
        over one short APDU's worth of data is held back for `GET RESPONSE` to drain,
        replacing the real SW with '61 XX' until the last chunk goes out."""
        data, sw = full[:-2], full[-2:]
        if len(data) <= _SHORT_APDU_CHUNK:
            return data + sw
        chunk, self._pending_response = (
            data[:_SHORT_APDU_CHUNK],
            data[_SHORT_APDU_CHUNK:],
        )
        self._pending_sw = sw
        remaining = len(self._pending_response)
        return response(chunk, (SW_MORE_DATA_AVAILABLE, remaining % 256))

    def _get_response(self, apdu: CommandAPDU) -> bytes:
        if not self._pending_response:
            return response(b"", SW_FILE_NOT_FOUND)
        chunk_len = min(apdu.le or _SHORT_APDU_CHUNK, len(self._pending_response))
        chunk, self._pending_response = (
            self._pending_response[:chunk_len],
            self._pending_response[chunk_len:],
        )
        if self._pending_response:
            remaining = len(self._pending_response)
            return response(chunk, (SW_MORE_DATA_AVAILABLE, remaining % 256))
        sw, self._pending_sw = self._pending_sw, b""
        return chunk + sw


def serve(
    card: Card, sock: socket.socket, stop: threading.Event, atr_served: threading.Event
) -> None:
    """Runs on its own thread: services vpcd's socket until told to stop or the socket
    closes out from under it, so the caller's foreground command (the real `oct`/`ykman`
    invocation this whole double exists to drive) can run concurrently.

    `atr_served` is set the first time an ATR request is answered -- `pcscd`'s own
    `IFDHICCPresence` polling is what sends that request, so a caller waiting on this
    event is waiting on the actual presence check to have happened at least once, rather
    than guessing at `pcscd`'s poll interval with a fixed sleep."""
    sock.settimeout(0.5)
    while not stop.is_set():
        try:
            frame = recv_frame(sock)
        except socket.timeout:
            continue
        except (ConnectionError, OSError):
            return
        if len(frame) == 1 and frame[0] in _VPCD_CONTROL_VALUES:
            ctrl = frame[0]
            if ctrl == VPCD_CTRL_RESET:
                card.reset()
            elif ctrl == VPCD_CTRL_ATR:
                send_frame(sock, ATR)
                atr_served.set()
            # ON/OFF: nothing beyond acknowledging power state is modelled.
            continue
        try:
            try:
                reply = card.handle(frame)
            except ValueError:
                reply = response(b"", SW_INCORRECT_PARAMETERS)
            send_frame(sock, reply)
        except (ConnectionError, OSError):
            return


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Connect to vsmartcard-vpcd as the card side, dispatch APDUs into the "
            "OpenPGP/PIV double, and run COMMAND against it."
        )
    )
    parser.add_argument(
        "command", nargs=argparse.REMAINDER, help="COMMAND [ARGS...], separated by '--'"
    )
    args = parser.parse_args(argv)
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error(
            "a COMMAND to run once the virtual reader is connected is required"
        )

    card = Card()
    sock = socket.create_connection((VPCD_HOST, VPCD_PORT), timeout=5)
    stop = threading.Event()
    atr_served = threading.Event()
    thread = threading.Thread(
        target=serve, args=(card, sock, stop, atr_served), daemon=True
    )
    thread.start()
    try:
        # Do not run a ceremony until pcscd has polled this card for an ATR.
        if not atr_served.wait(timeout=5):
            print(
                "hardware-double-reader: timed out waiting for pcscd's ATR request",
                file=sys.stderr,
            )
            return 1
        # Give pcscd time to publish the state change after receiving the ATR.
        time.sleep(0.5)
        result = subprocess.run(command, close_fds=False)
        return result.returncode
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
