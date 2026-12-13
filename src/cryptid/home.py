"""The app home directory: the one place cryptid keeps state."""

import fcntl
import os
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

# A class picks the tree; these two directory names belong to cryptid alone.
TREES = {
    "secret": "private",
    "public": "public",
}
BOOKKEEPING_NAMES = frozenset(
    {".", "..", "metadata", ".staging", ".pending", "inputs.json"}
)


class Refused(Exception):
    """The layout will not admit what was asked for."""


def payload_filename(value: str) -> str:
    """A declared output is one payload, never a path or a bookkeeping record."""
    if (
        not value
        or value in BOOKKEEPING_NAMES
        or any(character in value for character in ("/", "\\", "\0"))
    ):
        raise Refused(f"output {value!r} must be a single nonreserved filename")
    return value


def artifact_name(name: str) -> tuple[str, ...]:
    """Split a logical name into path segments, refusing anything that escapes the box.

    Names are slash-separated by convention (`alice/card-sign`), and that convention is
    the operator's own legibility rather than something cryptid attaches meaning to.
    """
    segments = tuple(name.split("/"))

    if any(
        not segment
        or segment in BOOKKEEPING_NAMES
        or segment == "current"
        or "\\" in segment
        or "\0" in segment
        for segment in segments
    ):
        raise Refused(f"artifact name '{name}' is not a usable path")

    if any("@" in segment for segment in segments):
        raise Refused(f"artifact name '{name}' contains '@', which names a generation")

    return segments


@dataclass(frozen=True)
class Home:
    """An app home directory. The ISO's is one possible root, never the only one."""

    root: Path
    schema_path: Path | None = None

    @property
    def schema(self) -> Path:
        """The default schema directory, owned by the app home."""
        return self.root / "schema"

    @property
    def schema_file(self) -> Path:
        return (
            self.schema_path
            if self.schema_path is not None
            else self.schema / "default.nix"
        )

    @property
    def public(self) -> Path:
        return self.root / "public"

    @property
    def private(self) -> Path:
        return self.root / "private"

    @property
    def vault_directory(self) -> Path:
        """Immutable vault generations, kept apart from `public/`'s ordinary outputs."""
        return self.root / "vault"

    @property
    def vault_is_open(self) -> bool:
        return self.private.is_dir() and not self.private.is_symlink()

    def create(self) -> None:
        """Create what exists with the vault closed. `private/` arrives with the vault."""
        if self.schema_path is None:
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
        try:
            descriptor = os.open(self.mutation_lock, os.O_CREAT | os.O_RDWR, 0o600)
        except FileNotFoundError as error:
            raise Refused(f"cryptid home does not exist: {self.root}") from error
        except OSError as error:
            raise Refused(f"cannot open the mutation lock: {error}") from error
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
