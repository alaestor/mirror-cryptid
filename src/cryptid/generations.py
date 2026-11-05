"""Generations: the directory is the record."""

import re
import shutil
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .home import Refused, payload_filename

# Readable UTC timestamps are metadata; the per-artifact sequence orders publications.
TIMESTAMP = "%Y%m%dT%H%M%S"

GENERATION = re.compile(r"\A(?P<written>\d{8}T\d{6})@(?P<number>\d+)\Z")

METADATA = "metadata"

# A half-built generation is named so it cannot be mistaken for a finished one, by cryptid
STAGING = ".staging"


# Enough history to cover a rotation window, and the operator's to change.
def now() -> str:
    return datetime.now(UTC).strftime(TIMESTAMP)


def operation_id() -> str:
    return uuid.uuid4().hex


@dataclass(frozen=True)
class Metadata:
    """What the directory cannot say for itself, and nothing more.

    The creation timestamp is redundant with the write-timestamp and kept anyway, because
    grepping for it beats parsing directory names. Deployment and publication operation
    identities cannot be recovered from directory names or payloads. A public key,
    purpose, and exposure tier are declared in the schema or observable by `probe`;
    recording them here would be a second source of truth for something `verify`
    already reconciles.
    """

    created: str
    deployed: str | None = None
    operation: str | None = None

    def render(self) -> str:
        lines = [f"created: {self.created}"]
        if self.deployed is not None:
            lines.append(f"deployed: {self.deployed}")
        if self.operation is not None:
            lines.append(f"operation: {self.operation}")
        return "".join(f"{line}\n" for line in lines)

    @classmethod
    def parse(cls, text: str) -> "Metadata":
        fields: dict[str, str] = {}

        for line in text.splitlines():
            if not line.strip():
                continue

            key, separator, value = line.partition(":")
            if not separator:
                raise Refused(f"metadata line is not 'key: value': {line!r}")

            key = key.strip()
            if key not in ("created", "deployed", "operation"):
                raise Refused(f"metadata carries an unknown field '{key}'")

            fields[key] = value.strip()

        if "created" not in fields:
            raise Refused("metadata records no creation timestamp")

        return cls(**fields)


@dataclass(frozen=True, order=True)
class Generation:
    """One immutable physical identity of a logical name."""

    written: str
    number: int
    path: Path

    @property
    def name(self) -> str:
        return f"{self.written}@{self.number}"

    def metadata(self) -> Metadata:
        try:
            text = (self.path / METADATA).read_text()
        except OSError as error:
            raise Refused(f"{self.name} has no readable metadata: {error}") from error

        return Metadata.parse(text)

    def files(self) -> list[Path]:
        """The plugin's own files. Their names are the plugin's business, not cryptid's."""
        return sorted(entry for entry in self.path.iterdir() if entry.name != METADATA)

    def primary(self, payload: str | None = None) -> Path:
        """Address the declared payload without mistaking sidecars for user material."""
        if payload is not None:
            chosen = self.path / payload_filename(payload)
        else:
            files = self.files()
            if len(files) != 1:
                raise Refused(
                    f"{self.name} holds {len(files)} files, not one; declare a primary payload"
                )
            chosen = files[0]
        if not chosen.is_file() or chosen.is_symlink():
            raise Refused(f"{self.name} has no regular primary payload {chosen.name!r}")
        return chosen


def read(artifact: Path) -> list[Generation]:
    """Every generation of one logical name, in ascending publication sequence.

    A directory that does not name a generation is left alone rather than complained
    about: a plugin's box is shared with the operator, and cryptid reads the filesystem as
    it finds it.
    """
    if not artifact.is_dir():
        return []

    found = []
    for entry in artifact.iterdir():
        match = GENERATION.fullmatch(entry.name)
        if match and entry.is_dir():
            found.append(
                Generation(
                    written=match["written"],
                    number=int(match["number"]),
                    path=entry,
                )
            )

    # Imported histories use the same sequence contract. Ambiguous numbers must
    # be resolved explicitly, not by guessing from a possibly corrected clock.
    numbers = [generation.number for generation in found]
    if len(set(numbers)) != len(numbers):
        raise Refused(f"{artifact}: duplicate generation numbers; renumber the history")
    return sorted(found, key=lambda generation: generation.number)


def current(artifact: Path) -> Generation | None:
    """The highest publication sequence is current, regardless of clock changes."""
    generations = read(artifact)
    return generations[-1] if generations else None


def next_number(artifact: Path) -> int:
    """Numbers are assigned once and never reused, so this counts past the highest."""
    generations = read(artifact)
    return max((generation.number for generation in generations), default=0) + 1


def orphaned(secret: Path, public: Path) -> Generation | None:
    """The secret half's current generation, if a split-artifact `apply` committed it but
    never committed its matching public half -- the window between two `Staging.commit()`
    calls in one `with` block that a crash (not an ordinary exception; `stage()` itself
    cleans up any staging an exception leaves mid-flight) can still land in. `None` when
    the pair is whole, or when neither half exists yet and a caller's normal generative
    path applies.

    New pairs share an operation identity in metadata. Legacy timestamp pairs are
    accepted only if neither history contains another generation in that second.
    """
    secret_generation = current(secret)
    if secret_generation is None:
        return None

    public_generation = current(public)
    if public_generation is not None:
        secret_id = secret_generation.metadata().operation
        public_id = public_generation.metadata().operation
        if secret_id is not None or public_id is not None:
            return (
                None
                if secret_id is not None and secret_id == public_id
                else secret_generation
            )
        if public_generation.written == secret_generation.written and all(
            sum(item.written == secret_generation.written for item in read(box)) == 1
            for box in (secret, public)
        ):
            return None

    return secret_generation


@dataclass
class Staging:
    """A generation being built. It becomes real, or it leaves nothing behind."""

    path: Path
    written: str
    number: int
    metadata: Metadata
    generation: Generation | None = None

    def commit(self) -> Generation:
        (self.path / METADATA).write_text(self.metadata.render())
        for entry in self.path.rglob("*"):
            if entry.is_symlink():
                raise Refused("generation payloads must not contain symbolic links")
            entry.chmod(0o700 if entry.is_dir() else 0o600)

        destination = self.path.with_name(f"{self.written}@{self.number}")
        if destination.exists():
            raise Refused(f"{destination.name} already exists; nothing was overwritten")

        # A rename within one directory is the atomic step: until it runs, the app home
        self.path.rename(destination)

        self.generation = Generation(
            written=self.written, number=self.number, path=destination
        )
        return self.generation


@contextmanager
def stage(
    artifact: Path,
    metadata: Metadata | None = None,
    written: str | None = None,
    operation: str | None = None,
) -> Iterator[Staging]:
    """Build a generation in a temporary area beside its destination, then commit it.

    Beside, rather than in `/tmp`, for two reasons: a rename within one directory is
    atomic where a copy across filesystems is not, and secret material must never be
    written outside the vault, not even in passing.
    """
    written = now() if written is None else written
    number = next_number(artifact)
    staging = Staging(
        path=artifact / f"{written}@{number}{STAGING}",
        written=written,
        number=number,
        metadata=Metadata(created=written, operation=operation)
        if metadata is None
        else metadata,
    )

    # `mkdir(parents=True)` may create ancestors that did not exist before this call —
    # `artifact` itself, on a plugin's first-ever generation. Failure has to leave exactly
    created_ancestors: list[Path] = []
    ancestor = staging.path.parent
    while not ancestor.exists():
        created_ancestors.append(ancestor)
        ancestor = ancestor.parent

    for ancestor in reversed(created_ancestors):
        ancestor.mkdir(mode=0o700)
    staging.path.mkdir(mode=0o700)
    try:
        yield staging
        if staging.generation is None:
            staging.commit()
    except BaseException:
        shutil.rmtree(staging.path, ignore_errors=True)
        for ancestor in created_ancestors:
            try:
                ancestor.rmdir()
            except OSError:
                # Not empty — something else landed there during the attempt, or a
                break
        raise
