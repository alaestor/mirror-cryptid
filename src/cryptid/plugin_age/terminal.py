"""Deliver a cached PIV PIN to age's terminal-only plugin callback."""

import os
import pty
import selectors
import signal
import subprocess
import termios
import time
from contextlib import ExitStack, suppress

from .errors import Refused


def _write_all(fd: int, data: bytes) -> None:
    remaining = memoryview(data)
    while remaining:
        written = os.write(fd, remaining)
        if not written:
            raise OSError("write made no progress")
        remaining = remaining[written:]


def decrypt(identity: str, ciphertext: bytes, pin: str | None, serial: str) -> bytes:
    """Answer one expected PIN prompt, never retrying or using the caller's terminal.

    Ciphertext travels through an anonymous fd; the terminal is only for the callback.
    A new session prevents age from opening the user's /dev/tty. Its pinned terminal
    implementation then falls back to the private terminal on stdin.
    """
    if pin is not None and (
        not pin
        or any(ord(character) < 32 or ord(character) == 127 for character in pin)
    ):
        raise Refused("PIV PIN is empty or contains a terminal control delimiter")
    data = controlling = terminal = -1
    process = None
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
        expected = f"Enter PIN for YubiKey with serial {serial} ".encode()
        answered = False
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
                    else:
                        pending.extend(chunk)
                        if expected in pending:
                            if pin is None:
                                raise Refused("age requested an unbudgeted PIV PIN")
                            if answered:
                                raise Refused(
                                    "age requested the PIV PIN again; refusing an automatic retry"
                                )
                            _write_all(controlling, (pin + "\n").encode())
                            answered = True
                            pending.clear()
                        if len(pending) > 8192:
                            raise Refused(
                                "age issued an unexpected terminal interaction"
                            )
        remainder, errors = process.communicate()
        output.extend(remainder)
        diagnostic.extend(errors)
        if process.returncode:
            # Neither terminal output nor native diagnostics may disclose a PIN.
            detail = diagnostic.decode(errors="replace").strip()
            if pin:
                detail = detail.replace(pin, "[redacted]")
            raise Refused(f"age PIV decryption failed: {detail or process.returncode}")
        return bytes(output)
    except OSError as error:
        raise Refused(f"age PIV decryption could not run: {error}") from error
    finally:
        with ExitStack() as descriptors:
            for fd in (data, controlling, terminal):
                if fd != -1:
                    descriptors.callback(os.close, fd)
            if process is not None:
                if process.poll() is None:
                    with suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)
                process.communicate()
