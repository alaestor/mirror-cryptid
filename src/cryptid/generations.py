"""Generations: the directory is the record.

A generation is a directory named `<write-timestamp>@<N>`, holding the plugin's files and
one metadata file. Both identifiers travel with it and answer different questions: `@N` is
the stable operator-facing number, assigned once and never reused, and the timestamp is
the physical detail of when the files were written. Timestamp first means `ls` sorts
chronologically and the newest one *is* current, with no pointer file to get wrong.

Nothing here is an index. Every fact lives in the path or in a file `cat` explains, so a
generation built by hand with `mkdir` and a text editor reads back exactly as one cryptid
wrote. See docs/state.md and ADR-0026.
"""

import re
import shutil
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .home import Refused

# The legacy scripts' shape. UTC, so that listing and sorting stays chronological across
# machines and timezones rather than only usually.
TIMESTAMP = "%Y%m%dT%H%M%S"

GENERATION = re.compile(r"\A(?P<written>\d{8}T\d{6})@(?P<number>\d+)\Z")

METADATA = "metadata"

# A half-built generation is named so it cannot be mistaken for a finished one, by cryptid
# or by a person reading the directory. It is removed on failure; one surviving a crash is
# visibly not a generation.
STAGING = ".staging"

# Enough history to cover a rotation window, and the operator's to change.
DEFAULT_KEEP = 5


def now() -> str:
    return datetime.now(UTC).strftime(TIMESTAMP)


@dataclass(frozen=True)
class Metadata:
    """What the directory cannot say for itself, and nothing more.

    The creation timestamp is redundant with the write-timestamp and kept anyway, because
    grepping for it beats parsing directory names. The deployment target is the one fact
    no amount of looking at the material recovers. A public key, a purpose, an exposure
    tier are declared in the schema or observable by `probe`; recording them here would be
    a second source of truth for something `verify` already reconciles.
    """

    created: str
    deployed: str | None = None

    def render(self) -> str:
        lines = [f"created: {self.created}"]
        if self.deployed is not None:
            lines.append(f"deployed: {self.deployed}")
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
            if key not in ("created", "deployed"):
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


def read(artifact: Path) -> list[Generation]:
    """Every generation of one logical name, oldest first.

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

    return sorted(found)


def current(artifact: Path) -> Generation | None:
    """The newest write-timestamp is current. There is no pointer file."""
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

    Matched by `written`, the timestamp both halves of one `apply` stage under -- not by
    number, which each half counts independently.
    """
    secret_generation = current(secret)
    if secret_generation is None:
        return None

    public_generation = current(public)
    if (
        public_generation is not None
        and public_generation.written == secret_generation.written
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

        destination = self.path.with_name(f"{self.written}@{self.number}")
        if destination.exists():
            raise Refused(f"{destination.name} already exists; nothing was overwritten")

        # A rename within one directory is the atomic step: until it runs, the app home
        # holds no generation at all (ADR-0011).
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
        metadata=Metadata(created=written) if metadata is None else metadata,
    )

    # `mkdir(parents=True)` may create ancestors that did not exist before this call —
    # `artifact` itself, on a plugin's first-ever generation. Failure has to leave exactly
    # what existed before it ran (ADR-0011's "zero trace"), so the ones it is about to
    # create are recorded here, deepest first, and unwound in that order if it fails.
    created_ancestors: list[Path] = []
    ancestor = staging.path.parent
    while not ancestor.exists():
        created_ancestors.append(ancestor)
        ancestor = ancestor.parent

    staging.path.mkdir(parents=True)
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
                # sibling staging directory is mid-flight. Leave it; only the
                # directories this call alone made are its business to remove.
                break
        raise


def prunable(
    artifact: Path,
    artifact_class: str,
    keep: int = DEFAULT_KEEP,
    pinned: Iterable[int] = (),
) -> list[Generation]:
    """Which generations garbage collection may take without asking.

    Never any of them under `secret`: deleting what the vault holds is an explicit,
    confirmed operation, no exceptions. Public and derived artifacts are freely
    regenerable, so they are the only things this returns, and a caller still has to pin
    anything old ciphertext depends on.
    """
    if artifact_class == "secret":
        return []

    if keep < 1:
        raise Refused("retention keeps at least the current generation")

    pinned = set(pinned)
    generations = read(artifact)

    return [
        generation
        for generation in generations[: max(len(generations) - keep, 0)]
        if generation.number not in pinned
    ]
