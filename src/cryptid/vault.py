"""The vault backend interface: five verbs, one folder path, and one thing to say.

The vault is part of cryptid's state, not an external precondition, so cryptid manages its
lifecycle the way the legacy `vault-init`/`vault-open`/`vault-close` scripts did. Every
backend implements exactly `init`, `open`, `close`, `status`, and `rekey` — variation lives
underneath the verbs, never in which verbs exist. `destroy` is deliberately absent:
deleting a vault generation is an operation on a file, not on the vault abstraction.

Every successful publication (`init`, `close`, `rekey`) is a fresh, immutable generation
under `Home.vault_directory`, reusing the same `<written>@<N>` shape and atomic-rename
commit `generations.py` gives credential artifacts — never an overwrite of the previous
container. `Vault.container` always names the *current* generation's file; a backend whose
verb needs a mutable working copy (LUKS's mount target, an in-flight `age` reseal) makes
one of its own and only ever publishes the finished result. Retention (`Vault.collect`)
only ever runs after a publish commits, so a failed `close` leaves every existing
generation untouched (see each backend's own module for how it gets there).

`recovery` is required of every backend too, and is not a sixth verb: it performs nothing
and changes nothing, it says how a person opens the container without any of this code.
Requiring it here is what stops a backend shipping without an answer.

Defining the interface at all is what stops the rest of cryptid from assuming a mountpoint,
which is the assumption tangled through every path the legacy scripts touched. Once open, a
vault is just a folder path.
"""

import hashlib
import json
import os
import shutil
import sys
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TypeVar

from . import _plugin_io, generations
from .generations import Generation
from .home import Home
from .manual import Step

T = TypeVar("T")


class VaultError(Exception):
    """The vault could not do what was asked, and said so in words."""


PASSPHRASE_ENV = "CRYPTID_VAULT_PASSPHRASE"
LINEAGE = ".cryptid-vault-lineage.json"

# Default number of retained vault generations, enough to recover from a bad close.
DEFAULT_RETAIN = 5


def lineage_path(home: Home) -> Path:
    return home.private / LINEAGE


def digest(path: Path) -> str:
    hashed = hashlib.sha256()
    try:
        with path.open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                hashed.update(block)
    except OSError as error:
        raise VaultError(f"cannot read vault container {path}: {error}") from error
    return hashed.hexdigest()


def record_lineage(home: Home, container: "Vault") -> None:
    """Bind the open private tree to the vault generation that produced it.

    Also what `vault adopt` calls (cli.py) to make an unmarked or divergent `private/`
    authoritative: adoption is not a distinct write, only a distinct reason to make one —
    the manifest never records anything about `private/`'s own contents, only which
    generation it claims to belong to.
    """
    if not home.vault_is_open:
        raise VaultError("cannot record lineage while the vault is closed")
    generation = container.generation
    if generation is None:
        raise VaultError("no vault generation exists to record lineage from")

    payload = {"generation": generation.name, "digest": digest(container.container)}
    destination = lineage_path(home)
    try:
        _plugin_io.write_json_record(destination, payload, mode=0o600)
    except OSError as error:
        raise VaultError(
            f"cannot write vault lineage manifest {destination}: {error}"
        ) from error


def reconcile_open(home: Home, container: "Vault", was_open: bool) -> None:
    """Validate an existing view, or record the generation just opened."""
    if home.vault_is_open:
        if was_open:
            validate_lineage(home, container)
        else:
            record_lineage(home, container)


def validate_lineage(home: Home, container: "Vault") -> None:
    """Refuse a private tree whose lineage does not name the current vault generation.

    Three distinct refusals, named in words rather than merged into one: a missing or
    unreadable manifest (`private/` was never marked, or was hand-emptied), a manifest
    naming a generation retention already collected (a missing source artifact), and a
    manifest naming a generation that is not the current one (the vault moved on since
    `private/` was last opened or adopted — the staleness `close` must never seal over).
    """
    if not home.vault_is_open:
        raise VaultError("the vault is closed; no private lineage is available")

    source = lineage_path(home)
    try:
        payload = json.loads(source.read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise VaultError(
            f"missing or invalid vault lineage manifest: {source}"
        ) from error
    if not isinstance(payload, dict) or "generation" not in payload:
        raise VaultError(f"invalid vault lineage manifest: {source}")

    named = payload["generation"]
    known = {generation.name: generation for generation in container.generations}
    if named not in known:
        raise VaultError(
            f"private vault lineage names generation '{named}', which no longer exists"
        )

    source_artifact = known[named].path / container.filename
    if payload.get("digest") != digest(source_artifact):
        raise VaultError(
            "private vault lineage conflicts with the vault generation it names"
        )

    current = container.generation
    if current is None or named != current.name:
        raise VaultError(
            f"private vault lineage names generation '{named}', which is not the current "
            "vault generation"
        )


def validate_passphrase(value: str) -> None:
    if not value:
        raise VaultError("a vault passphrase may not be empty")
    if any(ord(character) < 32 or character == "\x7f" for character in value):
        raise VaultError("a vault passphrase may not contain control characters")


def prompt_passphrase(
    prompt: Callable[[str], str], text: str, *, confirm: bool = False
) -> str:
    try:
        value = prompt(text)
        validate_passphrase(value)
        if confirm and value != prompt("confirm passphrase: "):
            raise VaultError("vault passphrases do not match")
    except EOFError as error:
        raise VaultError("no vault passphrase was provided") from error
    return value


def vault_passphrase(
    prompt: Callable[[str], str], text: str, *, confirm: bool = False
) -> str:
    """The vault's passphrase: `$CRYPTID_VAULT_PASSPHRASE` if the operator set it, a fresh
    prompt otherwise.

    Set-but-empty refuses, naming the variable, rather than falling back to `prompt` — a
    fallback would make a broken wrapper indistinguishable from an unset one, and the
    operator would "fix" it by typing the passphrase and never learn.
    """
    if PASSPHRASE_ENV in os.environ:
        value = os.environ[PASSPHRASE_ENV]
        try:
            validate_passphrase(value)
        except VaultError as error:
            raise VaultError(f"${PASSPHRASE_ENV}: {error}") from error
        return value

    return prompt_passphrase(prompt, text, confirm=confirm)


def with_vault_passphrase(
    action: Callable[[str], T], prompt: Callable[[str], str], text: str
) -> T:
    """As `vault_passphrase`, but for an `action` that can itself reject the passphrase.

    A `VaultError` `action` raises is renamed to name the environment variable when it
    supplied the passphrase, so a set-but-wrong value is distinguishable from a wrong
    prompt answer rather than being silently retried at a prompt.
    """
    from_env = PASSPHRASE_ENV in os.environ
    passphrase = vault_passphrase(prompt, text)

    try:
        return action(passphrase)
    except VaultError as error:
        if from_env:
            raise VaultError(f"${PASSPHRASE_ENV}: {error}") from error
        raise


@dataclass(frozen=True)
class Status:
    """Is it open? Where? What backend?"""

    provider: str
    is_open: bool
    container: Path | None
    private: Path | None = None
    attached: bool = False
    pending: Path | None = None
    warnings: tuple[str, ...] = ()

    def describe(self) -> str:
        return "\n".join((self._summary(), *self.warnings))

    def _summary(self) -> str:
        if self.is_open:
            return f"{self.provider}: open at {self.private}"
        if self.attached:
            return f"{self.provider}: attached but unmounted; run vault close"
        if self.pending is not None:
            return (
                f"{self.provider}: pending publication ({self.pending}); "
                "run vault close"
            )
        if self.container is None:
            return f"{self.provider}: no vault has been initialized"
        return f"{self.provider}: closed ({self.container})"


@dataclass(frozen=True)
class Recovery:
    """How a backend's container is opened and put away by hand, kept apart at the seam.

    `opening` is rendered before any plugin's own recovery steps and `closing` after all of
    them, because `recovery.py` interleaves `## The container` around `## What is inside`
    rather than emitting one after the other. A plugin's `use` step (importing a secret key
    out of `private/`, say) has to run while the container is still open, so the backend's
    own teardown — deleting `private/`, re-sealing it — cannot be handed over as a single
    undifferentiated block ahead of the plugins; the human-todo age-tarball walkthrough
    (2026-08-25) found exactly that: the container's cleanup deleted the key before the
    document ever told anyone to import it.
    """

    opening: list[Step]
    closing: list[Step]


class Vault(ABC):
    """One vault container, behind the five verbs every backend shares.

    Unlock is passphrase-only, everywhere, with no path that accepts a keyfile. That is
    the non-negotiable recovery floor: anything else makes recovery depend on a second
    artifact that can be lost separately from the passphrase in the operator's head.
    """

    provider: str

    # The one file a generation directory holds. Backend-fixed, not operator-facing —
    # `vault/<written>@<N>/<filename>` is the whole shape.
    filename: str

    # How many generations `publish` keeps. `backend()` sets this from `manifest.retain`;
    # the class default only applies when a backend is instantiated directly without one.
    retain: int = DEFAULT_RETAIN

    def __init__(self, home: Home):
        self.home = home

    @property
    def generations(self) -> list[Generation]:
        """Every published generation, oldest first. Never empty after a successful `init`."""
        return generations.read(self.home.vault_directory)

    @property
    def generation(self) -> Generation | None:
        """The current generation, or `None` before the first `init`."""
        return generations.current(self.home.vault_directory)

    @property
    def container(self) -> Path:
        """The current generation's file.

        Raises before the first `init` — a caller that has to tell "no vault yet" apart
        from "there is one, closed" reads `.generation` first, the way `status` does.
        """
        current = self.generation
        if current is None:
            raise VaultError("no vault has been initialized")
        return current.path / self.filename

    def publish(self, seal: Callable[[Path], None]) -> Generation:
        """Seal into a fresh, immutable generation and make it current.

        `seal` writes the finished container to the path it is given, inside a staging
        directory beside the rest of `vault/`. Nothing about the previous current
        generation is touched until the rename that commits the new one succeeds
        (`generations.stage`), so a `seal` failure leaves
        whatever was current before this call exactly as it was. Retention (`self.retain`)
        only ever runs after that commit, and never removes the generation it just made
        current.
        """
        with generations.stage(self.home.vault_directory) as staging:
            seal(staging.path / self.filename)

        assert staging.generation is not None
        try:
            self.collect()
        except OSError as error:
            print(
                f"cryptid: warning: could not prune old vault generations: {error}",
                file=sys.stderr,
            )
        if (
            self.generation != staging.generation
            or not (staging.generation.path / self.filename).is_file()
        ):
            raise VaultError(
                "new vault publication is unavailable; working state retained"
            )
        return staging.generation

    def check_init(self) -> None:
        """Validate `init` preconditions before prompting for passphrases."""
        if self.generation is not None:
            raise VaultError("a vault already exists; nothing was overwritten")

    def check_open(self) -> None:
        """Validate `open` preconditions before prompting for passphrases."""
        if self.generation is None:
            raise VaultError("no vault has been initialized; there is no vault to open")
        if self.status().is_open:
            raise VaultError("the vault is already open")

    def check_rekey(self) -> None:
        """Validate `rekey` preconditions before prompting for passphrases."""
        if self.generation is None:
            raise VaultError(
                "no vault has been initialized; there is no vault to rekey"
            )
        if self.status().is_open:
            raise VaultError("close the vault before changing its passphrase")

    def collect(self) -> None:
        """Remove every generation past `self.retain`, oldest first. Never the current one."""
        if self.retain < 1:
            raise VaultError("vault retention keeps at least the current generation")

        for stale in self.generations[: -self.retain]:
            shutil.rmtree(stale.path)

    @abstractmethod
    def init(self, passphrase: str) -> None:
        """Create a new container. Refuses if one already exists."""

    @abstractmethod
    def open(self, passphrase: str) -> None:
        """Make `private/` available."""

    @abstractmethod
    def close(self) -> None:
        """Tear down, and leave nothing decrypted."""

    @abstractmethod
    def status(self) -> Status:
        """Report what is true right now, by observation rather than by memory."""

    @abstractmethod
    def rekey(self, passphrase: str, replacement: str) -> None:
        """Change the unlock passphrase without touching the contents."""

    @abstractmethod
    def recovery(self) -> Recovery:
        """Opening this container by hand, with none of this code available.

        Part of the interface rather than an afterthought: a backend that cannot say how a
        person opens its container is a backend that fails the recovery floor,
        and the abstract method is what makes that impossible to ship by
        omission. What it returns ends up in `RECOVERY.md` verbatim (recovery.py), split at
        `Recovery.opening`/`Recovery.closing` so a plugin's own steps can be rendered
        between the two rather than after both.
        """


def backend(provider: str, home: Home, retain: int = DEFAULT_RETAIN) -> Vault:
    """The backend a schema's `vault.provider` names.

    Which providers a build admits is settled in Nix, where the composed backend set
    derives the enum. By the time a name reaches here it has already survived
    that enum, so an unknown one is a build that shipped a backend module without an
    implementation rather than an operator's typo. `retain` is the schema's own
    `vault.retain` (`manifest.retain`); a caller with no manifest in hand — a test,
    typically — gets the same default `publish` would fall back to on a bare backend.
    """
    from . import age, luks

    backends = {
        luks.Luks.provider: luks.Luks,
        age.AgeTarball.provider: age.AgeTarball,
    }

    if provider not in backends:
        raise VaultError(f"no implementation for vault provider '{provider}'")

    instance = backends[provider](home)
    instance.retain = retain
    return instance
