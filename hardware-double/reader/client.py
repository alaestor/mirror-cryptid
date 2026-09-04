#!/usr/bin/env python3
"""06's vpcd wire client (plan/07-hardware-simulation/06-the-virtual-reader.md): the
smart-card side of `vsmartcard-vpcd`'s wire protocol -- TCP, two-byte big-endian
length-prefixed frames, one-byte control opcodes for power on, power off, reset, and ATR
-- dispatching every APDU it receives into 05's responder (`hardware-double/responder`).
Imports nothing from cryptid and speaks none of its vocabulary beyond readers, cards, and
APDUs; started as this module rather than the responder or the harness importing anything
from it, so extracting this later is still a folder deletion and one flake-module line.

The wire protocol is vsmartcard's own, not `vicc`'s: only the framing and control-opcode
values documented in `virtualsmartcard/src/vpcd/vpcd.h` are used here (`VPCD_CTRL_LEN` 1;
`VPCD_CTRL_OFF`/`_ON`/`_RESET`/`_ATR` 0/1/2/4), verified against `vpcd.c`'s
`sendToVICC`/`recvFromVICC` framing directly -- a 2-byte big-endian length prefix, then
that many payload bytes, where a 1-byte payload equal to one of the four control values is
a control message and anything else is an APDU. `vicc`, the Python virtual-ICC framework
`vsmartcard-vpcd` also ships, is not imported or vendored; see
plan/07-hardware-simulation/06-the-virtual-reader.md for why.

`04`'s `libifdvpcd.so`, loaded by the harness's own `pcscd`, is configured (in
`etc/reader.conf.d/vpcd`, DEVICENAME `/dev/null:0x8C7B`) to run in *server* mode: it opens
a listening socket on port 35963 (slot 0) at reader-init time and waits for the card side
to connect. This client is therefore the TCP client, connecting out, not a server; the
double serves one card in one slot, so only 35963 (not the second slot's 35964) is used.

SELECT (INS 'A4', P1 '04') is not part of 05's responder: `OpenPGPApplet`, `PIVApplet`, and
`OtpApplet` each model one applet's state, and none models file/application selection --
that is this module's job, not the responder's. AID matching below is a startswith/prefix
match on each spec's own registered AID, not a byte-for-byte match against one card's serial
number or version, since PC/SC clients truncate or pad AIDs in tool-specific ways this
double does not need to reproduce to route correctly.

`ykman`'s own device discovery (`ykman/pcsc/__init__.py`) does not key off the ATR at all --
it matches on the PC/SC reader's own name containing "yubico yubikey", case-insensitively --
so the PID/ATR allowlisting this module's own history once called out as deliberately
unreproduced is, as of
[07/07](../../plan/07-hardware-simulation/07-the-reader-wears-a-yubikey-atr.md), reproduced
after all: the reader's `FRIENDLYNAME` (`flake-module.nix`'s `readerConfDir`) now names a
YubiKey, and `Card` grew `OtpApplet` below so `ykman`'s own device-info read (which does
fall back to a real applet, `yubikit.support._read_info_ccid`) finds a serial rather than
failing outright. That reason -- testing the PIV and OpenPGP landing paths through the
real `ykman`/`age-plugin-yubikey`, not just `oct` -- did not exist when this module served
`oct` alone, which addresses cards by ident and never asked for either.
"""

from __future__ import annotations

import argparse
import socket
import struct
import subprocess
import sys
import threading
import time

from responder import CTAPApplet, CommandAPDU, OpenPGPApplet, OtpApplet, PIVApplet
from responder.apdu import SW_INS_NOT_SUPPORTED, response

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
# the *low* bit up, '1/2/4/8', not high-to-low, so 'only TDi' is Y1 bit 0x08, not 0x01;
# found by tracing pcsclite's own `ATRDecodeAtr` (`src/atrhandler.c`) against this ATR's
# first, wrong, attempt (Y1='1', which pcsclite read as 'only TAi present' and so never
# saw a TDi at all, silently defaulting to T=0) -- K=8 -> 8 historical bytes follow),
# TD1='81' (Y2 nibble '8' -> TD2 only follows, T=1), TD2='01' (Y3 nibble '0' -> no further
# interface bytes, T=1 restated). The 8 historical bytes are unchanged from this ATR's
# original T=0-only form
# and remain the YubiKey 4 vector the `openpgp-card` crate's own test suite carries
# (`ocard/data/historical.rs::test_yk4`) verbatim: category indicator '00' (o-card 3.4.1
# pg 44 requires this exact value), a compact-TLV Card Capabilities DO ('73 00 00 80' --
# command chaining claimed, extended Lc/Le and extended length information both not),
# then the mandatory status indicator '05' (operational, life-cycle management available)
# and closing '90 00'. Real `openpgp-card`/PC/SC clients (`oct`'s "historical bytes" read
# in particular) reject a shorter or non-conforming historical-bytes block outright, even
# though nothing else about the ATR itself changed when `Card` below started actually
# implementing the chaining this DO claims -- extended Lc/Le still is not, and must not
# become, true here. 'FE' closes the ATR: TCK, the XOR of every byte from T0 through the
# last historical byte, mandatory once a protocol other than T=0-only is declared (ISO/IEC
# 7816-3 8.2.5) -- omitted from the original T=0-only ATR because it was, correctly,
# optional there.
#
# T=1 (not T=0) because that's what real YubiKey CCID interfaces actually negotiate --
# found by driving `age-plugin-yubikey` for real against this double and reading the
# error it gave, not by reasoning about the spec alone (plan/07-hardware-simulation/06's
# own idiom for this class of gap). `ykman`/`oct` (pyscard/opensc-pkcs11, both requesting
# T0|T1 as acceptable) never surfaced this: pcscd happily fell back to T=0, the only
# protocol this ATR declared as available. `age-plugin-yubikey`'s own dependency
# (`yubikey.rs`, via the `pcsc` crate) requests `Protocols::T1` specifically, matching a
# real YubiKey -- against a T=0-only ATR, pcscd's `SCardConnect` returns
# `SCARD_E_PROTO_MISMATCH` ("The requested protocols are incompatible with the protocol
# currently in use with the smart card"), since T=1 was never on offer.
ATR = bytes(
    [0x3B, 0x88, 0x81, 0x01, 0x00, 0x73, 0x00, 0x00, 0x80, 0x05, 0x90, 0x00, 0x6E]
)

# AID prefixes/values, from the specs 05's applets are themselves verified against: the
# OpenPGP card 3.4 spec section 6 registers 'D2 76 00 01 24 01' as the RID+category, with
# version/manufacturer/serial/RFU bytes following that real tools vary and this double
# does not model; SP 800-73-4 Appendix B registers the PIV Card Application AID in full
# ('A0 00 00 03 08 00 00 10 00 01 00'). Real PC/SC clients select on a *partial* AID as
# ISO 7816-4 allows -- `ykman` selects PIV on just the 5-byte RID 'A0 00 00 03 08' -- so
# matching has to accept either side as a prefix of the other, not only the incoming AID
# as a prefix of the registered one.
_OPENPGP_AID = bytes.fromhex("D27600012401")
_PIV_AID = bytes.fromhex("A000000308000010000100")
# Yubico's own registered RID+application for the YubiOTP applet, taken from
# `yubikit.core.smartcard.AID.OTP` -- there is no NIST/ISO spec for it, only the
# vendor's own client.
_OTP_AID = bytes.fromhex("A0000005272001")
# FIDO Alliance CTAP2 over ISO 7816-4 / PC/SC application AID.
_CTAP_AID = bytes.fromhex("A0000006472F0001")


def _aid_matches(selected: bytes, registered: bytes) -> bool:
    return selected.startswith(registered) or registered.startswith(selected)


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
# block -- 256 is the largest a short APDU's own 'Le'/'Lc' can name ('00' meaning 256),
# matching the ATR's own claim of chaining without extended length (`ATR` above).
_SHORT_APDU_CHUNK = 256

SW_MORE_DATA_AVAILABLE = 0x61


class Card:
    """One card's worth of state: both applets, and which one (if any) is currently
    selected. SELECT is the only instruction this class handles itself; every other APDU
    is handed to whichever applet SELECT last chose. RESET (the vpcd control opcode, which
    stands in for a real card's power-cycle) deselects and clears only session state --
    PIN/PUK values, retry counters, and generated keys are non-volatile and survive a
    power cycle on a real card, so `deselect()` (not `reset()`) is what each applet gets
    here; see either applet's own `deselect()` docstring for how getting this wrong was
    found (two real `oct pin set-admin` calls in one harness session, the second of which
    saw the first's own PIN change already undone by `pcscd` resetting the card between
    disconnects).

    Command chaining (an incoming command too long for one short APDU, CLA bit '10') and
    `GET RESPONSE` (a reply too long for one, ISO/IEC 7816-4 section 5.3.3's 'SW1=61')
    are handled here rather than in `responder/apdu.py`: this is the one place a raw APDU
    sequence -- as opposed to one already-dechained command -- is ever seen. Neither
    applet's own `handle()` needs to know either happened; a chained command is
    reassembled into one ordinary `CommandAPDU` before reaching it, and a long reply is
    chunked after it returns. Found necessary, not designed in advance: a real PIV
    certificate (`ykman piv certificates generate`, ~289 bytes) is the first object
    either applet has ever needed to write or read that doesn't fit one short APDU --
    everything before ADR-0074's real keys was a placeholder well under 256 bytes."""

    def __init__(self) -> None:
        self.openpgp = OpenPGPApplet()
        self.piv = PIVApplet()
        self.otp = OtpApplet()
        self.ctap = CTAPApplet()
        self.selected: OpenPGPApplet | PIVApplet | OtpApplet | CTAPApplet | None = None
        self._chain_header: tuple[int, int, int, int] | None = None
        self._chain_data = b""
        self._pending_response = b""
        self._pending_sw = b""

    def reset(self) -> None:
        self.openpgp.deselect()
        self.piv.deselect()
        self.otp.deselect()
        self.ctap.deselect()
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
            # acknowledge; nothing dispatches until the last block (CLA bit clear).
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
        # buffered chain's abandons that chain rather than splicing unrelated data into
        # it -- SELECT included, since nothing this double dispatches ever legitimately
        # continues a chain under a different instruction.
        self._chain_header, self._chain_data = None, b""

        if apdu.ins == 0xC0:
            return self._get_response(apdu)
        # Any other instruction abandons whatever a previous reply left unread -- a real
        # card does the same (section 5.3.3's own note that a new command other than
        # 'GET RESPONSE' cancels the pending reply), and it keeps this double from ever
        # handing out a stale chunk from an unrelated command.
        self._pending_response = b""
        self._pending_sw = b""

        if apdu.ins == 0xA4 and apdu.p1 == 0x04:
            if _aid_matches(apdu.data, _OPENPGP_AID):
                self.selected = self.openpgp
                return response(b"", SW_OK)
            if _aid_matches(apdu.data, _PIV_AID):
                self.selected = self.piv
                return response(b"", SW_OK)
            if _aid_matches(apdu.data, _OTP_AID):
                self.selected = self.otp
                # Unlike OpenPGP/PIV, SELECT's own reply carries session state --
                # see `OtpApplet.select_response`'s docstring.
                return response(self.otp.select_response(), SW_OK)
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
            send_frame(sock, card.handle(frame))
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
    # Wait for pcscd's own presence poll to see the card at least once before handing
    # control to COMMAND, rather than racing it -- without this, a command that connects
    # immediately after the reader comes up can see "card not present" even though the
    # double is fully live. 5s covers pcsclite's default polling interval with margin;
    # if no poll ever arrives this is a real problem with the connection, not something
    # worth waiting out silently, so COMMAND still runs and is left to report that.
    atr_served.wait(timeout=5)
    # One ATR response answered is not the same as pcscd's own reader-state machine
    # having finished propagating "card present" to PC/SC clients -- empirically,
    # `atr_served` alone still leaves a ~1-in-10 race where `oct list` sees no card even
    # though the event already fired (see plan/07-hardware-simulation/06's session notes).
    # A short fixed margin on top of the event, rather than a longer event timeout, closes
    # it because the remaining gap is pcscd's internal bookkeeping after the poll, not the
    # poll itself.
    time.sleep(0.5)
    try:
        # close_fds=False: Python's default (True) closes every inherited file
        # descriptor above stderr before exec, which silently breaks callers that pass
        # COMMAND a process-substitution path like `<(printf ...)` -- self-test.sh's own
        # `oct pin --admin-pin-old <(...)` -- since that FD is exactly the kind of
        # "extra" descriptor close_fds=True targets. COMMAND is a real tool the caller
        # chose and passed explicitly, not attacker-controlled input this double needs
        # to sandbox further.
        result = subprocess.run(command, close_fds=False)
        return result.returncode
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
