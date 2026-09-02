"""`path`: cryptid answers a query, and does not export (ADR-0079, ADR-0080).

Given one declared target, this resolves through the same target grammar `plan` and
`proof` already use (`Manifest.resolve`, ADR-0042) -- a second resolver would eventually
disagree with the first, and disagreement would surface as `proof` finding a target `path`
cannot. It picks the newest generation unless one is named, and joins the target's one
file onto it.

A declared name's `class` (`secret` or `public`) is what used to leave several files in
one box ambiguous; now that a `pgp` box is down to one file per class (ADR-0080), `class`
is also what picks *which* box -- a credential's plugin still writes both a secret half
and a public half, and `class` says which one the target itself is declared as
(docs/schema.md, "Credentials"). A landing is the one kind with no such attribute: its
artifacts are split across both sides by design (`modules/lib/_schema/eval.nix`'s own
note, "`class` is a question for the side being written, not for the target as a whole"),
so it is refused here rather than guessed at.

Nothing here mutates or creates -- no `home.artifact`, no `generations.stage`. A refusal
here is the operator's answer, not a crash: the target may be declared but never applied,
the named generation may not exist, or the artifact may be `secret`-class with the vault
shut. The vault is the confidentiality boundary, not this query (ADR-0079) -- so "vault
closed" is an ordinary refusal like the other two, not a policy this module enforces.
"""

from dataclasses import dataclass
from pathlib import Path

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

    if artifact_class is None:
        raise Refused(
            f"'{target.name}' has no single class of its own -- a landing's artifacts "
            "are split across both, so 'path' cannot answer for it"
        )

    if artifact_class == "secret" and not home.vault_is_open:
        raise Refused(f"'{target.name}' is secret-class and the vault is not open")

    box = home.prospective(artifact_class, target.type, target.name)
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

    files = chosen.files()

    if len(files) != 1:
        raise Refused(
            f"'{target.name}' at {chosen.name} holds {len(files)} files, not one -- "
            "'path' only answers for a box holding exactly one"
        )

    return Location(target, artifact_class, chosen, files[0])
