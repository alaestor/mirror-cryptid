"""Inspectable candidate values and per-command outcomes, never current PIN state."""

import json
import os
import shutil
from pathlib import Path

from .. import generations, roles
from .errors import Refused
from .provision import RETRY_POLICY

DIRECTORY = ".pending"
RECORD = "operation.json"


def write(directory: Path, record: dict) -> None:
    temporary = directory / ".operation.tmp"
    with temporary.open("w") as stream:
        temporary.chmod(0o600)
        json.dump(record, stream, sort_keys=True, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(directory / RECORD)
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def load(artifact: Path, serial: str, applet: str) -> dict | None:
    directory = artifact / DIRECTORY
    if not directory.exists():
        return None
    try:
        record = json.loads((directory / RECORD).read_text())
        if not isinstance(record, dict) or not isinstance(record.get("steps"), dict):
            raise ValueError("invalid operation record")
        if record["serial"] != serial or record["applet"] != applet:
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


def start(
    artifact: Path,
    serial: str,
    applet: str,
    labels: list[str],
    current: dict,
    candidate: dict,
    retries: dict | None = None,
) -> tuple[Path, dict]:
    artifact.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = artifact / DIRECTORY
    directory.mkdir(mode=0o700)
    for name, values in (("current.env", current), ("candidate.env", candidate)):
        with (directory / name).open("x") as stream:
            (directory / name).chmod(0o600)
            stream.write(roles.render(values))
            stream.flush()
            os.fsync(stream.fileno())
    record = {
        "serial": serial,
        "applet": applet,
        "steps": dict.fromkeys(labels, "saved"),
        "retries": retries or {},
    }
    write(directory, record)
    descriptor = os.open(artifact, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return directory, record


def finish(artifact: Path) -> generations.Generation:
    directory = artifact / DIRECTORY
    candidate = (directory / "candidate.env").read_text()
    policy = json.loads((directory / RECORD).read_text()).get("retries", {})
    current = generations.current(artifact)
    if (
        current is None
        or (current.path / roles.FILE).read_text() != candidate
        or not (current.path / RETRY_POLICY).exists()
        or json.loads((current.path / RETRY_POLICY).read_text()) != policy
    ):
        with generations.stage(artifact) as staged:
            (staged.path / roles.FILE).write_text(candidate)
            (staged.path / RETRY_POLICY).write_text(
                json.dumps(policy, sort_keys=True) + "\n"
            )
        current = staged.generation
    assert current is not None
    shutil.rmtree(directory)
    return current
