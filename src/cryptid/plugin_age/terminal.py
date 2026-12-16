"""Deliver a cached PIV PIN to age's terminal-only plugin callback."""

import os
import pty
import re
import selectors
import signal
import subprocess
import termios
import time
from collections.abc import Callable
from contextlib import suppress

from .. import cards
from .errors import Refused

_PIN_PROMPT = re.compile(
    rb"Enter PIN for YubiKey with serial (?:\xe2\x81\xa8)?([0-9]+)(?:\xe2\x81\xa9)?(?: |:)"
)
_TOUCH_PROMPT = re.compile(
    rb"\bplease\s+touch\b|\btouch\s+(?:your|the)\s+yubikey\b", re.IGNORECASE
)


def _write_all(fd: int, data: bytes) -> None:
    remaining = memoryview(data)
    while remaining:
        written = os.write(fd, remaining)
        if not written:
            raise OSError("write made no progress")
        remaining = remaining[written:]


def decrypt(
    identity: str,
    ciphertext: bytes,
    pin: str | None,
    serial: str,
    *,
    on_touch: Callable[[], None] | None = None,
) -> bytes:
    """Answer one expected PIN prompt, never retrying or using the caller's terminal.

    Ciphertext travels through an anonymous fd; the terminal is only for the callback.
    A new session prevents age from opening the user's /dev/tty. Its pinned terminal
    implementation then falls back to the private terminal on stdin.
    """
    expected_serial = cards.decimal_serial(serial)
    if expected_serial is None:
        raise Refused(f"invalid PIV YubiKey serial {serial!r}")
    if pin is not None and (
        not pin
        or any(ord(character) < 32 or ord(character) == 127 for character in pin)
    ):
        raise Refused("PIV PIN is empty or contains a terminal control delimiter")
    data = controlling = terminal = -1
    process = None
    reaped = False
    try:
        data = os.memfd_create("cryptid-age-ciphertext", os.MFD_CLOEXEC)
        controlling, terminal = pty.openpty()
        _write_all(data, ciphertext)
        os.lseek(data, 0, os.SEEK_SET)
        settings = termios.tcgetattr(terminal)
        settings[3] &= ~termios.ECHO
        termios.tcsetattr(terminal, termios.TCSANOW, settings)
        process = subprocess.Popen(
            ["age", "-d", "-i", identity, "-o", "-", f"/proc/self/fd/{data}"],
            stdin=terminal,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(data,),
            start_new_session=True,
            env={
                **os.environ,
                "LC_ALL": "C.UTF-8",
                "LANG": "C.UTF-8",
                "LANGUAGE": "en_US",
            },
        )
        os.close(terminal)
        terminal = -1
        output = bytearray()
        diagnostic = bytearray()
        pending = bytearray()
        answered = False
        touch_notified = False
        deadline = time.monotonic() + 60
        with selectors.DefaultSelector() as selector:
            selector.register(controlling, selectors.EVENT_READ, "terminal")
            selector.register(process.stdout, selectors.EVENT_READ, "output")
            selector.register(process.stderr, selectors.EVENT_READ, "diagnostic")
            while process.poll() is None:
                if time.monotonic() >= deadline:
                    raise Refused("age PIV proof timed out waiting for the token")
                for key, _ in selector.select(timeout=0.1):
                    try:
                        chunk = os.read(key.fd, 65536)
                    except OSError:
                        if key.data != "terminal":
                            raise
                        chunk = b""
                    if not chunk:
                        selector.unregister(key.fileobj)
                    elif key.data == "output":
                        output.extend(chunk)
                    elif key.data == "diagnostic":
                        diagnostic.extend(chunk)
                        if (
                            not touch_notified
                            and on_touch is not None
                            and _TOUCH_PROMPT.search(diagnostic) is not None
                        ):
                            touch_notified = True
                            on_touch()
                    else:
                        pending.extend(chunk)
                        if (match := _PIN_PROMPT.search(pending)) is not None:
                            prompted_serial = match.group(1).decode(errors="replace")
                            if cards.decimal_serial(prompted_serial) != expected_serial:
                                raise Refused(
                                    f"age requested PIN for YubiKey serial {prompted_serial}, "
                                    f"expected {expected_serial}"
                                )
                            if pin is None:
                                raise Refused("age requested an unbudgeted PIV PIN")
                            if answered:
                                raise Refused(
                                    "age requested the PIV PIN again; refusing an automatic retry"
                                )
                            _write_all(controlling, (pin + "\n").encode())
                            answered = True
                            pending.clear()
                        elif (
                            not touch_notified
                            and on_touch is not None
                            and _TOUCH_PROMPT.search(pending) is not None
                        ):
                            touch_notified = True
                            on_touch()
                            pending.clear()
                        if len(pending) > 8192:
                            raise Refused(
                                "age issued an unexpected terminal interaction"
                            )
        remaining = max(0.0, deadline - time.monotonic())
        try:
            remainder, errors = process.communicate(timeout=remaining)
            reaped = True
        except subprocess.TimeoutExpired as error:
            raise Refused(
                "age PIV proof timed out waiting for subprocess streams to close"
            ) from error
        output.extend(remainder)
        diagnostic.extend(errors)
        if process.returncode:
            # Neither terminal output nor native diagnostics may disclose a PIN.
            detail = diagnostic.decode(errors="replace").strip()
            if pin:
                detail = detail.replace(pin, "[redacted]")
            raise Refused(f"age PIV decryption failed: {detail or process.returncode}")
        return bytes(output)
    except (OSError, termios.error) as error:
        raise Refused(f"age PIV decryption could not run: {error}") from error
    finally:
        for fd in (data, controlling, terminal):
            if fd != -1:
                with suppress(OSError):
                    os.close(fd)
        if process is not None and not reaped:
            with suppress(ProcessLookupError, OSError):
                os.killpg(process.pid, signal.SIGKILL)
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    with suppress(OSError):
                        stream.close()
            with suppress(OSError, subprocess.SubprocessError):
                process.wait(timeout=5)
