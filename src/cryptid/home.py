"""The app home directory: the one place cryptid keeps state.

Cryptid owns the top two path levels and nothing below them. A `class` of `secret` or
`public` picks `private/` or `public/`, and a credential's `type` picks the plugin
subdirectory beneath that. Inside its own box a plugin owns whatever filenames it
produces; cryptid enforces the box and the versioning layered over those names, and never
templates or guesses a plugin's internal structure. See docs/state.md.

`private/` is where an open vault's contents are reachable and exists only while the vault
is open, which is what makes "is the vault open?" answerable by looking at the directory
rather than by asking a backend. Whether it got there by a mount or by an extraction is the
backend's business and nothing above it can tell. Writing secret material with the vault closed would put plaintext key
material on the ISO's disk, so it is refused here rather than caught later.
"""

import fcntl
import os
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

# A class picks the tree. These two names are cryptid's alone to decide, which is why the
# schema derives paths instead of declaring them (ADR-0023).
TREES = {
    "secret": "private",
    "public": "public",
}


class Refused(Exception):
    """The layout will not admit what was asked for."""


def artifact_name(name: str) -> tuple[str, ...]:
    """Split a logical name into path segments, refusing anything that escapes the box.

    Names are slash-separated by convention (`alice/card-sign`), and that convention is
    the operator's own legibility rather than something cryptid attaches meaning to.
    """
    segments = tuple(name.split("/"))

    if name == "" or any(segment in ("", ".", "..") for segment in segments):
        raise Refused(f"artifact name '{name}' is not a usable path")

    if any("@" in segment for segment in segments):
        raise Refused(f"artifact name '{name}' contains '@', which names a generation")

    return segments


@dataclass(frozen=True)
class Home:
    """An app home directory. The ISO's is one possible root, never the only one."""

    root: Path

    @property
    def schema(self) -> Path:
        """The schema is a directory so a plugin can colocate a fragment later."""
        return self.root / "schema"

    @property
    def public(self) -> Path:
        return self.root / "public"

    @property
    def private(self) -> Path:
        return self.root / "private"

    @property
    def vault_directory(self) -> Path:
        """Immutable vault generations, kept apart from `public/`'s ordinary outputs.

        A generation here is the vault container itself -- not its contents, which is
        `private/`'s business -- so this is neither `secret` nor `public` in the `class`
        sense, and holds its own tree the way those two do (ADR-0026's shape, applied to
        the container rather than to what it holds).
        """
        return self.root / "vault"

    @property
    def vault_is_open(self) -> bool:
        return self.private.is_dir()

    def create(self) -> None:
        """Create what exists with the vault closed. `private/` arrives with the vault."""
        self.schema.mkdir(parents=True, exist_ok=True)
        self.public.mkdir(parents=True, exist_ok=True)

    def tree(self, artifact_class: str) -> Path:
        if artifact_class not in TREES:
            raise Refused(f"unknown artifact class '{artifact_class}'")

        if artifact_class == "secret" and not self.vault_is_open:
            raise Refused("secret material has nowhere to go: the vault is not open")

        return self.root / TREES[artifact_class]

    def box(self, artifact_class: str, artifact_type: str) -> Path:
        """The `<class>/<type>/` box whose contents belong to one plugin."""
        if not artifact_type or "/" in artifact_type:
            raise Refused(f"'{artifact_type}' is not a plugin name")

        return self.tree(artifact_class) / artifact_type

    def artifact(self, artifact_class: str, artifact_type: str, name: str) -> Path:
        """Where one logical name's generations live."""
        # For the refusal: secret material with the vault shut has nowhere to go.
        self.box(artifact_class, artifact_type)

        return self.prospective(artifact_class, artifact_type, name)

    def prospective(self, artifact_class: str, artifact_type: str, name: str) -> Path:
        """The same path, derived for printing rather than for writing.

        `explain` and `RECOVERY.md` have to name where secret material lives while the
        vault is shut — a path is not secret, and a recovery document that could only be
        written with the vault open would be useless exactly when it is needed. So the
        derivation is shared and the *refusal* is not: `artifact` still declines to hand
        back a secret path there is nowhere to write to.
        """
        if artifact_class not in TREES:
            raise Refused(f"unknown artifact class '{artifact_class}'")

        if not artifact_type or "/" in artifact_type:
            raise Refused(f"'{artifact_type}' is not a plugin name")

        tree = self.root / TREES[artifact_class]

        return tree.joinpath(artifact_type, *artifact_name(name))

    @property
    def recovery(self) -> Path:
        """The generated runbook, in the clear, beside the container it opens."""
        return self.root / "RECOVERY.md"

    @property
    def mutation_lock(self) -> Path:
        return self.root / ".mutation.lock"

    @contextmanager
    def mutate(self):
        """Serialize state changes without constraining read-only commands."""
        descriptor = os.open(self.mutation_lock, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise Refused(
                    "another cryptid mutation is already running for this home"
                ) from error
            yield
        finally:
            os.close(descriptor)
