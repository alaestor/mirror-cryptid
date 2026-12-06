"""What every mechanism's verbs share: where an `outputs` target's generations live, the
input generations it records, public packet validation, and reading one file back via `sq`.

The per-mechanism half -- which `sq` invocation mints the artifact, and what counts as
proof of it -- belongs to that mechanism's own module, never here.
"""

import json
from pathlib import Path
from typing import Any

from .. import _plugin_io, artifact, generations
from ..home import Home
from . import scope, tool
from .constants import CERT, INPUTS, KEY
from .errors import Refused


def home_of(request: dict[str, Any]) -> Home:
    return Home(Path(request["home"]["root"]))


def inspect(material: Path, purpose: str = "certification") -> dict[str, Any]:
    """`sq inspect` for one file, in a scratch home of its own."""
    with tool.sq_home() as (_, work):
        return scope.inspect(work, material, purpose)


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

    if current is None or not (current.path / KEY).is_file():
        raise Refused(f"'{name}' has not been minted yet; {purpose}")

    return current.path / KEY, current.name


def current_certificate(
    home: Home, name: str, purpose: str, *, schema: dict[str, Any] | None = None
) -> Path:
    """`name`'s current public certificate -- touchless, reads only what a shut vault
    already exposes."""
    producer = _plugin_io.credential_artifact_name(
        schema or {}, artifact.credential_name(name), "public", Refused
    )
    current = generations.current(scope.public_artifact(home, producer))

    if current is None or not (current.path / CERT).is_file():
        raise Refused(f"'{name}' has not been minted yet; {purpose}")

    return current.path / CERT


def current_public_generation(
    home: Home, name: str, *, schema: dict[str, Any] | None = None
) -> str | None:
    """The generation `name`'s certificate is currently at, or `None` for none."""
    producer = _plugin_io.credential_artifact_name(
        schema or {}, artifact.credential_name(name), "public", Refused
    )
    return _current_generation(home, "public", producer)


def current_secret_generation(home: Home, name: str) -> str | None:
    """The generation `name`'s secret key is currently at, or `None` for none."""
    return _current_generation(home, "secret", artifact.credential_name(name))


def _current_generation(home: Home, artifact_class: str, name: str) -> str | None:
    """Derived through `prospective` rather than `artifact`, because `plan` and `probe`
    both read this and both have to answer with the vault shut."""
    current = generations.current(home.prospective(artifact_class, "pgp", name))

    return current.name if current else None


def recorded(generation: generations.Generation) -> dict[str, Any] | None:
    """What `apply` last worked from, or `None` if this generation predates recording it."""
    record = generation.path / INPUTS

    if not record.is_file():
        return None

    try:
        return json.loads(record.read_text())
    except (json.JSONDecodeError, UnicodeDecodeError, OSError):
        return None


def write_recorded(directory: Path, payload: dict[str, Any]) -> None:
    _plugin_io.write_json_record(directory / INPUTS, payload)


def validate_public_packets(
    work: Path,
    candidate: Path,
    *,
    kind: str,
    required_packets: tuple[str, ...] = ("Public-Key Packet",),
) -> None:
    """Refuse any secret packet before a private-scratch artifact is copied to `public/`."""
    packets = tool.sq(work, "packet", "dump", str(candidate))
    lines = packets.splitlines()
    for line in lines:
        if line.startswith(("Secret-Key Packet", "Secret-Subkey Packet")):
            raise Refused(f"the {kind} carries secret key material")
    for required in required_packets:
        if not any(line.startswith(required) for line in lines):
            raise Refused(f"the {kind} carries no {required}")
