"""Durable enrollment intent: filesystem rollback cannot undo a FIDO credential."""

import json
import os
import shutil
from pathlib import Path

from .. import generations
from .constants import LANDING_RECORD, PRIVATE, PUBLIC
from .errors import Refused

DIRECTORY = ".pending"
INTENT = "intent.json"


def sync(path: Path) -> None:
    """Flush the handle and intent before asking for a separate signing proof."""
    for entry in (*path.iterdir(), path):
        with_fd = os.open(entry, os.O_RDONLY)
        try:
            os.fsync(with_fd)
        finally:
            os.close(with_fd)


def begin(box: Path, scoped: dict) -> tuple[Path, dict, bool]:
    path = box / DIRECTORY
    if path.exists():
        try:
            intent = json.loads((path / INTENT).read_text())
        except (OSError, ValueError) as error:
            raise Refused(
                f"unreadable pending enrollment at {path}; inspect it before retrying"
            ) from error
        if intent["scoped"] != scoped:
            raise Refused(
                f"pending enrollment at {path} belongs to a different declaration; inspect it before changing policy"
            )
        return path, intent, False
    path.mkdir(parents=True, mode=0o700)
    intent = {
        "scoped": scoped,
        "operation": generations.operation_id(),
        "written": generations.now(),
    }
    (path / INTENT).write_text(json.dumps(intent))
    (path / INTENT).chmod(0o600)
    sync(path)
    descriptor = os.open(box, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return path, intent, True


def publish(
    box: Path, intent: dict, files: dict[str, Path | str]
) -> generations.Generation:
    """Reuse an already published half after interruption, never mint another key."""
    current = generations.current(box)
    if current and current.metadata().operation == intent["operation"]:
        return current
    with generations.stage(
        box, written=intent["written"], operation=intent["operation"]
    ) as staged:
        for name, content in files.items():
            if isinstance(content, Path):
                shutil.copyfile(content, staged.path / name)
            else:
                (staged.path / name).write_text(content)
        published = staged.commit()
        sync(published.path)
        descriptor = os.open(box, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return published


def promote(
    path: Path, intent: dict, public: Path
) -> tuple[generations.Generation, generations.Generation]:
    record = json.loads((path / LANDING_RECORD).read_text())
    secret = publish(path.parent, intent, {PRIVATE: path / PRIVATE})
    published = publish(
        public,
        intent,
        {PUBLIC: record["line"] + "\n", LANDING_RECORD: json.dumps(record)},
    )
    shutil.rmtree(path)
    return secret, published


def guidance(path: Path) -> str:
    return (
        f"Pending enrollment retained at {path}. The authenticator may already hold a credential; "
        "do not reset it or repeat enrollment. Retry this target to prove and publish the saved handle. "
        "If the handle or public half is missing, inspect the selected device with fido2-token -L; "
        "from a new private directory inside the open vault use ssh-keygen -K -O device=DEVICE "
        "to download resident handles. Match their public fingerprints before any narrowly scoped cleanup."
    )
