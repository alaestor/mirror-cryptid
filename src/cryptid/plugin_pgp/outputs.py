"""What every mechanism's verbs share: where an `outputs` target's generations live, the
input generations it records, and reading one file back through `sq`.

The per-mechanism half -- which `sq` invocation mints the artifact, and what counts as
proof of it -- belongs to that mechanism's own module, never here.
"""

import json
import tempfile
from pathlib import Path
from typing import Any

from .. import artifact, generations
from ..home import Home
from . import scope
from .constants import CERT, INPUTS, KEY
from .errors import Refused


def home_of(request: dict[str, Any]) -> Home:
    return Home(Path(request["home"]["root"]))


def inspect(material: Path) -> dict[str, Any]:
    """`sq inspect` for one file, in a scratch home of its own."""
    with tempfile.TemporaryDirectory(prefix="cryptid-pgp.") as scratch:
        work = Path(scratch) / "sq-home"
        work.mkdir()
        return scope.inspect(work, material)


def box(home: Home, target: dict[str, Any]) -> Path:
    """Where this output's generations live, whether any exist yet or not."""
    return home.prospective(
        target["attributes"]["class"], target["type"], target["name"]
    )


def current_secret_key(home: Home, name: str, purpose: str) -> tuple[Path, str]:
    """`name`'s current vault-resident secret key, and the generation it came from."""
    current = generations.current(
        scope.secret_artifact(home, artifact.credential_name(name))
    )

    if current is None:
        raise Refused(f"'{name}' has not been minted yet; {purpose}")

    return current.path / KEY, current.name


def current_certificate(
    home: Home, name: str, purpose: str, *, schema: dict[str, Any] | None = None
) -> Path:
    """`name`'s current public certificate -- touchless, reads only what a shut vault
    already exposes."""
    producer = artifact.credential_artifact_name(
        schema or {}, artifact.credential_name(name), "public"
    )
    current = generations.current(scope.public_artifact(home, producer))

    if current is None or not (current.path / CERT).is_file():
        raise Refused(f"'{name}' has not been minted yet; {purpose}")

    return current.path / CERT


def current_public_generation(
    home: Home, name: str, *, schema: dict[str, Any] | None = None
) -> str | None:
    """The generation `name`'s certificate is currently at, or `None` for none."""
    producer = artifact.credential_artifact_name(
        schema or {}, artifact.credential_name(name), "public"
    )
    return _current_generation(home, "public", producer)


def current_secret_generation(home: Home, name: str) -> str | None:
    """The generation `name`'s secret key is currently at, or `None` for none."""
    return _current_generation(home, "secret", artifact.credential_name(name))


def _current_generation(home: Home, artifact_class: str, name: str) -> str | None:
    """Derived through `prospective` rather than `artifact`, because `plan` and `probe`
    both read this and both have to answer with the vault shut: `artifact` refuses a
    `secret` path there is nowhere to write to, which is right for `apply` and wrong here.
    A shut vault simply has no generation to find, which is an answer rather than an
    error."""
    current = generations.current(home.prospective(artifact_class, "pgp", name))

    return current.name if current else None


def recorded(generation: generations.Generation) -> dict[str, Any] | None:
    """What `apply` last worked from, or `None` if this generation predates recording it."""
    record = generation.path / INPUTS

    if not record.is_file():
        return None

    try:
        return json.loads(record.read_text())
    except json.JSONDecodeError:
        return None
