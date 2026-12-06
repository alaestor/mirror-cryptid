"""Shared I/O helpers for the built-in plugins (ADR-0042)."""

import json
import os
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TypeVar

from . import artifact, roles

T = TypeVar("T")


def read_secret_fd(
    descriptor: int,
    refused: type[Exception],
    *,
    label: str = "secret",
    allow_newlines: bool = False,
) -> str:
    """Read a UTF-8 secret from an inherited file descriptor and close it."""
    if (
        not isinstance(descriptor, int)
        or isinstance(descriptor, bool)
        or descriptor < 0
    ):
        raise refused(f"{label} descriptor is not a valid file descriptor")
    with os.fdopen(descriptor, "rb") as stream:
        raw = stream.read()
    try:
        value = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise refused(f"{label} is not valid UTF-8") from error
    if not allow_newlines and roles.UNSAFE.search(value):
        raise refused(f"{label} contains a control character or line separator")
    return value


def read_request_secret(
    request: Mapping[str, Any],
    key: str,
    refused: type[Exception],
    *,
    allow_newlines: bool = False,
) -> str:
    """Read one named secret from a plugin request's `secrets` map."""
    delivered = request.get("secrets", {})
    if not isinstance(delivered, Mapping) or key not in delivered:
        raise refused(f"needed '{key}' on a secret fd and did not get one")
    return read_secret_fd(
        delivered[key], refused, label=f"secret '{key}'", allow_newlines=allow_newlines
    )


def encode_stdin_lines(lines: Sequence[str], refused: type[Exception]) -> bytes:
    """Encode line-delimited stdin secrets, refusing embedded line breaks or NULs."""
    for line in lines:
        if any(character in line for character in ("\n", "\r", "\0")):
            raise refused(
                "stdin secret input must not contain newlines, carriage returns, or NUL bytes"
            )
    return "".join(f"{line}\n" for line in lines).encode("utf-8")


def redact_secrets(text: str, secrets: Sequence[str]) -> str:
    """Replace any non-empty secret value that leaked into tool diagnostics."""
    cleaned = text
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        cleaned = cleaned.replace(secret, "[redacted]")
    return cleaned


def run_stdin(
    runner: Callable[[list[str], bytes], T],
    argv: list[str],
    lines: Sequence[str],
    refused: type[Exception],
    *,
    redact: bool = True,
) -> T:
    """Validate and pipe line-delimited secrets through `runner`, redacting errors."""
    payload = encode_stdin_lines(lines, refused)
    try:
        return runner(argv, payload)
    except refused as error:
        if not redact:
            raise
        raise refused(redact_secrets(str(error), lines)) from error


def sync_directory(directory: Path) -> None:
    """Fsync a directory entry update without following a symlink."""
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(directory, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read_json_record(
    path: Path,
    refused: type[Exception],
    *,
    label: str | None = None,
    optional: bool = True,
) -> dict[str, Any] | None:
    """Read a JSON object record without following symlinks."""
    name = label or str(path)
    if path.is_symlink():
        raise refused(f"{name} must not be a symlink")
    if not path.exists():
        if optional:
            return None
        raise refused(f"{name} is missing")
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise refused(f"could not read {name}: {error}") from error
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise refused(f"{name} is corrupt: {error}") from error
    if not isinstance(parsed, dict):
        raise refused(f"{name} must be a JSON object")
    return parsed


def write_json_record(
    path: Path, data: Mapping[str, Any], *, mode: int = 0o600
) -> None:
    """Atomically write a JSON object record with fsync and directory fsync."""
    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(temporary, flags, mode)
    except FileExistsError:
        temporary.unlink(missing_ok=True)
        descriptor = os.open(temporary, flags, mode)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    sync_directory(path.parent)


def credential_artifact_name(
    schema: dict[str, Any],
    credential: str,
    side: str,
    refused: type[Exception],
) -> str:
    """Resolve a credential side's storage owner, translating lookup errors."""
    try:
        return artifact.credential_artifact_name(schema, credential, side)
    except ValueError as error:
        raise refused(str(error)) from error
