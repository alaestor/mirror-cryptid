"""Durable enrollment intent: filesystem rollback cannot undo a FIDO credential."""

import json
import os
import shutil
import tempfile
from pathlib import Path

from .. import _plugin_io, generations
from ..cards import decimal_serial
from .constants import LANDING_RECORD, PRIVATE, PUBLIC
from .errors import Refused

DIRECTORY = ".pending"
INTENT = "intent.json"


def sync(path: Path) -> None:
    """Flush regular files in `path` and the directory itself before signing proof."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    for entry in path.iterdir():
        if entry.is_symlink() or not entry.is_file():
            continue
        with_fd = os.open(entry, flags)
        try:
            os.fsync(with_fd)
        finally:
            os.close(with_fd)
    _plugin_io.sync_directory(path)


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
            _plugin_io.sync_directory(created.parent)


def _same_scope(recorded: dict, declared: dict) -> bool:
    if recorded.keys() != declared.keys():
        return False
    for key, value in declared.items():
        if key == "serial":
            if decimal_serial(recorded.get(key)) != decimal_serial(value):
                return False
        elif recorded.get(key) != value:
            return False
    return True


def _read_validated_intent(path: Path, scoped: dict) -> dict:
    if path.is_symlink():
        raise Refused(
            f"pending enrollment at {path} is a symlink; inspect it before retrying"
        )
    try:
        intent = _plugin_io.read_json_record(
            path / INTENT, Refused, label="pending intent", optional=False
        )
    except Refused as error:
        raise Refused(
            f"unreadable pending enrollment at {path}; inspect it before retrying"
        ) from error
    assert intent is not None
    if (
        not isinstance(intent.get("scoped"), dict)
        or not isinstance(intent.get("operation"), str)
        or not isinstance(intent.get("written"), str)
    ):
        raise Refused(
            f"unreadable pending enrollment at {path}; inspect it before retrying"
        )
    if not _same_scope(intent["scoped"], scoped):
        raise Refused(
            f"pending enrollment at {path} belongs to a different declaration; inspect it before changing policy"
        )
    return intent


def inspect(box: Path, scoped: dict) -> tuple[Path, dict] | None:
    """Validate an existing `.pending` directory without creating one."""
    path = box / DIRECTORY
    if not path.exists() and not path.is_symlink():
        return None
    return path, _read_validated_intent(path, scoped)


def begin(box: Path, scoped: dict) -> tuple[Path, dict, bool]:
    path = box / DIRECTORY
    if path.exists() or path.is_symlink():
        return path, _read_validated_intent(path, scoped), False
    _mkdir_and_sync(box)
    intent = {
        "scoped": scoped,
        "operation": generations.operation_id(),
        "written": generations.now(),
    }
    with tempfile.TemporaryDirectory(dir=box, prefix=".pending-stage.") as staging:
        stage = Path(staging)
        stage.chmod(0o700)
        _plugin_io.write_json_record(stage / INTENT, intent, mode=0o600)
        stage.rename(path)
    _plugin_io.sync_directory(box)
    return path, intent, True


def _payload(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file() or not (data := path.read_bytes()):
        raise Refused(
            f"missing or invalid enrollment payload at {path}; preserve pending state"
        )
    return data


def _check_files(
    generation: generations.Generation, files: dict[str, Path | str]
) -> None:
    for name, content in files.items():
        expected = _payload(content) if isinstance(content, Path) else content.encode()
        actual = _payload(generation.path / name)
        if actual != expected:
            raise Refused(
                f"published {name} differs from pending enrollment; preserve both copies"
            )


def _public_files(path: Path, intent: dict) -> dict[str, str]:
    record = _plugin_io.read_json_record(
        path / LANDING_RECORD, Refused, label="pending landing record", optional=False
    )
    assert record is not None
    line = _payload(path / PUBLIC).decode().strip()
    if not line or record != {**intent["scoped"], "line": line}:
        raise Refused(
            "pending landing record does not match enrollment scope and public key"
        )
    return {PUBLIC: line + "\n", LANDING_RECORD: json.dumps(record, indent=2) + "\n"}


def already_committed(
    secret_box: Path, public_box: Path, intent: dict
) -> tuple[generations.Generation, generations.Generation] | None:
    """Return `(secret, public)` if both halves already committed for `intent`."""
    secret = generations.current(secret_box)
    public = generations.current(public_box)
    operation = intent.get("operation")
    if (
        secret is not None
        and public is not None
        and secret.metadata().operation == operation
        and public.metadata().operation == operation
    ):
        path = secret_box / DIRECTORY
        _check_files(secret, {PRIVATE: path / PRIVATE})
        _check_files(public, _public_files(path, intent))
        return secret, public
    return None


def publish(
    box: Path, intent: dict, files: dict[str, Path | str]
) -> generations.Generation:
    """Reuse an already published half after interruption, never mint another key."""
    current = generations.current(box)
    if current and current.metadata().operation == intent["operation"]:
        _check_files(current, files)
        return current
    with generations.stage(
        box, written=intent["written"], operation=intent["operation"]
    ) as staged:
        for name, content in files.items():
            if isinstance(content, Path):
                shutil.copyfile(content, staged.path / name)
            else:
                (staged.path / name).write_text(content)
        return staged.commit()


def promote(
    path: Path, intent: dict, public: Path
) -> tuple[generations.Generation, generations.Generation]:
    files = _public_files(path, intent)
    secret = publish(path.parent, intent, {PRIVATE: path / PRIVATE})
    published = publish(public, intent, files)
    _check_files(secret, {PRIVATE: path / PRIVATE})
    _check_files(published, files)
    shutil.rmtree(path)
    _plugin_io.sync_directory(path.parent)
    return secret, published


def guidance(path: Path, *, discoverable: bool = True) -> str:
    recovery = (
        "If the handle or public half is missing, inspect the selected device with fido2-token -L; "
        "from a new private directory inside the open vault use ssh-keygen -K -O device=DEVICE "
        "to download resident handles. Match their public fingerprints before any narrowly scoped cleanup."
        if discoverable
        else "This credential is non-discoverable, so the token cannot re-export its handle with "
        "ssh-keygen -K; preserve the files under this directory or inspect before any cleanup."
    )
    return (
        f"Pending enrollment retained at {path}. The authenticator may already hold a credential; "
        "do not reset it or repeat enrollment. Retry this target to prove and publish the saved handle. "
        + recovery
    )
