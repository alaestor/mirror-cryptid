#!/usr/bin/env python3
"""vpcd wire client: bridges vsmartcard-vpcd TCP frames to the simulated applets."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
from typing import Callable

from responder import (
    CTAPApplet,
    CommandAPDU,
    ManagementApplet,
    OpenPGPApplet,
    OtpApplet,
    PIVApplet,
)
from responder.apdu import SW_INCORRECT_PARAMETERS, SW_WRONG_LENGTH, response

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
# '8' -> only TD1 is present, specifying T=1 and historical bytes).
ATR = bytes(
    [0x3B, 0x88, 0x81, 0x01, 0x00, 0x73, 0x00, 0x00, 0x80, 0x05, 0x90, 0x00, 0x6E]
)

# OpenPGP card 3.4 spec section 6 registers 'D2 76 00 01 24 01' as the RID+category,
# with a full AID up to 16 bytes carrying version, manufacturer, and serial bytes.
_OPENPGP_AID = bytes.fromhex("D27600012401")
_PIV_AID = bytes.fromhex("A000000308000010000100")
# Yubico's registered RID+application for the YubiOTP applet (`yubikit.core.smartcard.AID.OTP`).
_OTP_AID = bytes.fromhex("A0000005272001")
_MANAGEMENT_AID = bytes.fromhex("A000000527471117")
# FIDO Alliance CTAP2 over ISO 7816-4 / PC/SC application AID.
_CTAP_AID = bytes.fromhex("A0000006472F0001")


def _matches_openpgp(selected: bytes) -> bool:
    return 5 <= len(selected) <= 16 and (
        selected.startswith(_OPENPGP_AID) or _OPENPGP_AID.startswith(selected)
    )


def _matches_piv(selected: bytes) -> bool:
    return len(selected) >= 5 and _PIV_AID.startswith(selected)


def _matches_exact(registered: bytes) -> Callable[[bytes], bool]:
    return lambda selected: len(selected) >= 5 and selected == registered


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


# Maximum payload per short (non-extended) APDU for command chaining and GET RESPONSE.
_SHORT_APDU_CHUNK = 256

SW_MORE_DATA_AVAILABLE = 0x61


@dataclass(frozen=True)
class _AppletEntry:
    attr: str
    matches: Callable[[bytes], bool]
    has_select_body: bool
    reset_method: str


class Card:
    """One card's worth of state across all five applets and the active selection."""

    _APPLET_SPECS: tuple[_AppletEntry, ...] = (
        _AppletEntry("openpgp", _matches_openpgp, False, "deselect"),
        _AppletEntry("piv", _matches_piv, True, "deselect"),
        _AppletEntry("otp", _matches_exact(_OTP_AID), True, "deselect"),
        _AppletEntry("management", _matches_exact(_MANAGEMENT_AID), True, "deselect"),
        # VPCD resets the PC/SC session between clients, not the physical USB device.
        _AppletEntry("ctap", _matches_exact(_CTAP_AID), True, "disconnect"),
    )

    def __init__(self) -> None:
        self.openpgp = OpenPGPApplet()
        self.piv = PIVApplet()
        self.otp = OtpApplet()
        self.ctap = CTAPApplet()
        self.management = ManagementApplet()
        self.selected: (
            OpenPGPApplet | PIVApplet | OtpApplet | ManagementApplet | CTAPApplet | None
        ) = None
        self._chain_header: tuple[int, int, int, int] | None = None
        self._chain_data = b""
        self._pending_response = b""
        self._pending_sw = b""

    def reset(self) -> None:
        for entry in self._APPLET_SPECS:
            getattr(getattr(self, entry.attr), entry.reset_method)()
        self.selected = None
        self._chain_header = None
        self._chain_data = b""
        self._pending_response = b""
        self._pending_sw = b""

    def handle(self, raw: bytes) -> bytes:
        try:
            apdu = CommandAPDU.parse(raw)
        except ValueError:
            return response(b"", SW_WRONG_LENGTH)

        chain_header = (apdu.cla & ~0x10, apdu.ins, apdu.p1, apdu.p2)
        if apdu.cla & 0x10:
            # More blocks of a chained command follow -- buffer this block's data.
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
        # Non-matching header abandons any incomplete command chain.
        self._chain_header, self._chain_data = None, b""

        if apdu.cla == 0x00 and apdu.ins == 0xC0:
            return self._get_response(apdu)
        # Any non-GET-RESPONSE instruction discards unread pending response data.
        self._pending_response = b""
        self._pending_sw = b""

        if apdu.cla == 0x00 and apdu.ins == 0xA4 and apdu.p1 == 0x04:
            if self.selected is not None:
                self.selected.deselect()
            for entry in self._APPLET_SPECS:
                if entry.matches(apdu.data):
                    applet = getattr(self, entry.attr)
                    self.selected = applet
                    body = applet.select_response() if entry.has_select_body else b""
                    return response(body, SW_OK)
            self.selected = None
            return response(b"", SW_FILE_NOT_FOUND)
        if self.selected is None:
            return response(b"", SW_FILE_NOT_FOUND)
        return self._deliver(self.selected.handle(apdu), apdu.le)

    def _deliver(self, full: bytes, le: int | None = None) -> bytes:
        """`full` is a complete `response()` (data plus its trailing 2-byte SW). Anything
        over `le` (or one short APDU's worth of data) is held back for `GET RESPONSE`
        to drain, replacing the real SW with '61 XX' until the last chunk goes out."""
        data, sw = full[:-2], full[-2:]
        limit = min(le or _SHORT_APDU_CHUNK, _SHORT_APDU_CHUNK)
        if len(data) <= limit:
            return data + sw
        chunk, self._pending_response = data[:limit], data[limit:]
        self._pending_sw = sw
        remaining = len(self._pending_response)
        return response(
            chunk, (SW_MORE_DATA_AVAILABLE, 0 if remaining >= 256 else remaining)
        )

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
            return response(
                chunk, (SW_MORE_DATA_AVAILABLE, 0 if remaining >= 256 else remaining)
            )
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
            if ctrl in (VPCD_CTRL_OFF, VPCD_CTRL_ON, VPCD_CTRL_RESET):
                card.reset()
            elif ctrl == VPCD_CTRL_ATR:
                send_frame(sock, ATR)
                atr_served.set()
            continue
        try:
            try:
                reply = card.handle(frame)
            except ValueError:
                reply = response(b"", SW_INCORRECT_PARAMETERS)
            except Exception:
                traceback.print_exc(file=sys.stderr)
                reply = response(b"", b"\x6f\x00")
            send_frame(sock, reply)
        except (ConnectionError, OSError):
            return


def _connect_vpcd(host: str, port: int, timeout: float = 5.0) -> socket.socket:
    deadline = time.monotonic() + timeout
    while True:
        remaining = max(0.1, deadline - time.monotonic())
        try:
            return socket.create_connection((host, port), timeout=remaining)
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Connect to vsmartcard-vpcd as the card side, dispatch APDUs into the "
            "five-applet YubiKey hardware double, and run COMMAND against it."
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
    sock = _connect_vpcd(VPCD_HOST, VPCD_PORT, timeout=5)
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
        # Preserve inherited file descriptors for secret-FD callers such as `--pin-fd`.
        result = subprocess.run(command, close_fds=False)
        return result.returncode
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
