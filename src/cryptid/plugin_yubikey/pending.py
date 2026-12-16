"""Inspectable candidate values and per-command outcomes, never current PIN state."""

import os
import shutil
import tempfile
from pathlib import Path

from .. import _plugin_io, generations, roles
from ..cards import decimal_serial
from .errors import Refused
from .provision import RETRY_POLICY

DIRECTORY = ".pending"
RECORD = "operation.json"


def sync_directory(directory: Path) -> None:
    _plugin_io.sync_directory(directory)


def write(directory: Path, record: dict) -> None:
    _plugin_io.write_json_record(directory / RECORD, record, mode=0o600)


def write_secret(path: Path, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def _read_regular_utf8(path: Path, label: str) -> str:
    if path.is_symlink():
        raise Refused(f"{label} must not be a symlink")
    if not path.is_file():
        raise Refused(f"{label} is missing")
    try:
        return path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise Refused(f"unreadable {label}: {error}") from error


def load(artifact: Path, serial: str | int | None, applet: str) -> dict | None:
    directory = artifact / DIRECTORY
    try:
        if directory.is_symlink():
            raise ValueError("pending journal is a symlink")
        if not directory.exists():
            return None
        record = _plugin_io.read_json_record(
            directory / RECORD,
            ValueError,
            label="operation record",
            optional=False,
        )
        assert record is not None
        if not isinstance(record.get("steps"), dict):
            raise ValueError("invalid operation record")
        expected_serial = decimal_serial(serial)
        recorded_serial = decimal_serial(record.get("serial"))
        if (
            expected_serial is None
            or recorded_serial != expected_serial
            or record.get("applet") != applet
        ):
            raise ValueError("device declaration changed")
        if not record["steps"] or any(
            state != "confirmed" for state in record["steps"].values()
        ):
            raise ValueError("a hardware outcome is unconfirmed")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise Refused(
            f"pending {applet} operation at {directory}: {error}; stop before authenticating. "
            "Preserve current.env and candidate.env; inspect operation.json and reconcile "
            "the named step using native tools. Do not retry provisioning or guess a PIN."
        ) from error
    return record


def _mkdir_and_sync(path: Path) -> None:
    missing: list[Path] = []
    probe = path
    while not probe.exists():
        missing.append(probe)
        if probe.parent == probe:
            break
        probe = probe.parent
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    for created in reversed(missing):
        if created.parent.exists():
            sync_directory(created.parent)


def start(
    artifact: Path,
    serial: str,
    applet: str,
    labels: list[str],
    current: dict,
    candidate: dict,
    retries: dict | None = None,
) -> tuple[Path, dict]:
    normalized = decimal_serial(serial)
    if normalized is None:
        raise Refused(f"invalid decimal card serial '{serial}'")
    _mkdir_and_sync(artifact)
    directory = artifact / DIRECTORY
    if directory.exists() or directory.is_symlink():
        raise Refused(f"pending hardware state already exists at {directory}")
    record = {
        "serial": normalized,
        "applet": applet,
        "steps": dict.fromkeys(labels, "saved"),
        "retries": retries or {},
    }
    with tempfile.TemporaryDirectory(dir=artifact, prefix=".pending-stage.") as name:
        stage = Path(name)
        write_secret(stage / "current.env", roles.render(current))
        write_secret(stage / "candidate.env", roles.render(candidate))
        write(stage, record)
        stage.rename(directory)
    sync_directory(artifact)
    return directory, record


def _current_matches(
    current: generations.Generation | None, candidate: str, policy: dict, binding: str
) -> bool:
    if current is None:
        return False
    payload = current.path / roles.FILE
    if payload.is_symlink() or not payload.is_file():
        return False
    try:
        identity = current.path / roles.BINDING
        if (
            identity.is_symlink()
            or not identity.is_file()
            or identity.read_bytes() != binding.encode()
        ):
            return False
        if payload.read_bytes().decode("utf-8") != candidate:
            return False
    except (OSError, UnicodeDecodeError):
        return False
    retry_file = current.path / RETRY_POLICY
    try:
        recorded = _plugin_io.read_json_record(
            retry_file, Refused, label="retry policy", optional=False
        )
    except Refused:
        return False
    return recorded == policy


def finish(artifact: Path) -> generations.Generation:
    directory = artifact / DIRECTORY
    if directory.is_symlink() or not directory.is_dir():
        raise Refused(f"pending directory {directory} is missing or invalid")
    candidate = _read_regular_utf8(
        directory / "candidate.env",
        f"pending candidates at {directory / 'candidate.env'}",
    )
    record = _plugin_io.read_json_record(
        directory / RECORD,
        Refused,
        label=f"pending operation record at {directory / RECORD}",
        optional=False,
    )
    assert record is not None
    steps = record.get("steps")
    if (
        not isinstance(steps, dict)
        or not steps
        or any(state != "confirmed" for state in steps.values())
    ):
        raise Refused(
            f"pending operation at {directory / RECORD} has unconfirmed steps; refusing to publish"
        )
    policy = record.get("retries", {})
    if not isinstance(policy, dict):
        raise Refused(f"pending retry policy at {directory / RECORD} is invalid")
    current = generations.current(artifact)
    binding = roles.binding(record.get("serial"), record.get("applet"))
    if not _current_matches(current, candidate, policy, binding):
        with generations.stage(artifact) as staged:
            write_secret(staged.path / roles.BINDING, binding)
            write_secret(staged.path / roles.FILE, candidate)
            _plugin_io.write_json_record(staged.path / RETRY_POLICY, policy, mode=0o600)
        current = staged.generation
    assert current is not None
    shutil.rmtree(directory)
    sync_directory(artifact)
    return current
