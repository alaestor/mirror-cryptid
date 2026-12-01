"""`path`: cryptid answers a query, and does not export."""

from dataclasses import dataclass
from pathlib import Path

from . import artifact
from .generations import Generation, read
from .home import Home, Refused
from .manifest import Manifest, Target


@dataclass(frozen=True)
class Location:
    """One target's one file, at one generation."""

    target: Target
    artifact_class: str
    generation: Generation
    file: Path

    def as_dict(self) -> dict[str, str]:
        return {
            "path": str(self.file),
            "generation": self.generation.name,
            "class": self.artifact_class,
            "type": self.target.type,
        }


def generations_of(
    home: Home, manifest: Manifest, name: str
) -> tuple[Target, str, list[Generation]]:
    """A target's declared class, and every generation its box holds, oldest first.

    Shared between resolving one file and listing `--generations`: both start from the
    same box, and neither writes to it.
    """
    target = manifest.resolve(name)
    artifact_class = target.attributes.get("class")

    if target.kind == "landings" and artifact_class is None:
        selectors = ", ".join(
            repr(f"{name}.{side}")
            for side in sorted(target.attributes.get("artifacts", {}))
        )
        detail = (
            f"choose an artifact side: {selectors}"
            if selectors
            else "it declares no artifact sides"
        )
        raise Refused(f"'{name}' names a landing; {detail}")

    try:
        owner = artifact.box_name(target, manifest.data)
    except ValueError as error:
        public = f"{artifact.credential_name(target.name)}.public"
        raise Refused(f"{error}; use '{public}' for the public artifact") from error

    if artifact_class == "secret" and not home.vault_is_open:
        raise Refused(f"'{target.name}' is secret-class and the vault is not open")

    box = home.prospective(artifact_class, target.type, owner)
    found = read(box)

    if not found:
        raise Refused(f"'{target.name}' is declared but has never been applied")

    return target, artifact_class, found


def locate(
    home: Home, manifest: Manifest, name: str, generation: str | None = None
) -> Location:
    """The one file `path` answers with: the newest generation, or one named explicitly."""
    target, artifact_class, found = generations_of(home, manifest, name)

    if generation is None:
        chosen = found[-1]
    else:
        matching = [candidate for candidate in found if candidate.name == generation]

        if not matching:
            raise Refused(f"'{target.name}' has no generation named '{generation}'")

        chosen = matching[0]

    payload = target.attributes.get("payload") or target.attributes.get("output")
    return Location(target, artifact_class, chosen, chosen.primary(payload))
