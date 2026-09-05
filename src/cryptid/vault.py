"""The vault backend interface: five verbs, one folder path, and one thing to say.

The vault is part of cryptid's state, not an external precondition, so cryptid manages its
lifecycle the way the legacy `vault-init`/`vault-open`/`vault-close` scripts did. Every
backend implements exactly `init`, `open`, `close`, `status`, and `rekey` — variation lives
underneath the verbs, never in which verbs exist. `destroy` is deliberately absent:
deleting `vault.img` is an operation on a file, not on the vault abstraction.

`recovery` is required of every backend too, and is not a sixth verb: it performs nothing
and changes nothing, it says how a person opens the container without any of this code.
Requiring it here is what stops a backend shipping without an answer (ADR-0017).

Defining the interface at all is what stops the rest of cryptid from assuming a mountpoint,
which is the assumption tangled through every path the legacy scripts touched. Once open, a
vault is just a folder path. See docs/state.md, ADR-0014, and ADR-0027.
"""

import hashlib
import json
import os
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import TypeVar
from pathlib import Path

from .home import Home
from .manual import Step


class VaultError(Exception):
    """The vault could not do what was asked, and said so in words."""


PASSPHRASE_ENV = "CRYPTID_VAULT_PASSPHRASE"
LINEAGE = ".cryptid-vault-lineage.json"


def lineage_path(home: Home) -> Path:
    return home.private / LINEAGE



def digest(path: Path) -> str:
    hashed = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            hashed.update(block)
    return hashed.hexdigest()


def record_lineage(home: Home, container: "Vault") -> None:
    """Bind the open private tree to the encrypted artifact that produced it."""
    if not home.vault_is_open:
        raise VaultError("cannot record lineage while the vault is closed")
    payload = {"container": container.container.name, "digest": digest(container.container)}
    destination = lineage_path(home)
    temporary = destination.with_name(f".{destination.name}.tmp")
    temporary.write_text(json.dumps(payload, sort_keys=True) + "\n")
    os.replace(temporary, destination)


def validate_lineage(home: Home, container: "Vault") -> None:
    """Refuse a private tree not known to come from the current vault artifact."""
    if not home.vault_is_open:
        raise VaultError("the vault is closed; no private lineage is available")
    source = lineage_path(home)
    try:
        payload = json.loads(source.read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise VaultError(f"missing or invalid vault lineage manifest: {source}") from error
    if not isinstance(payload, dict):
        raise VaultError("invalid vault lineage manifest")
    if payload.get("container") != container.container.name:
        raise VaultError("private vault lineage names a different container")
    if payload.get("digest") != digest(container.container):
        raise VaultError("private vault lineage conflicts with the current container")

T = TypeVar("T")


def vault_passphrase(prompt: Callable[[str], str], text: str) -> str:
    """The vault's passphrase: `$CRYPTID_VAULT_PASSPHRASE` if the operator set it, a fresh
    prompt otherwise (ADR-0028).

    Set-but-empty refuses, naming the variable, rather than falling back to `prompt` — a
    fallback would make a broken wrapper indistinguishable from an unset one, and the
    operator would "fix" it by typing the passphrase and never learn.
    """
    if PASSPHRASE_ENV in os.environ:
        value = os.environ[PASSPHRASE_ENV]
        if not value:
            raise VaultError(f"${PASSPHRASE_ENV} is set but empty")
        return value

    return prompt(text)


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
    container: Path
    private: Path | None = None

    def describe(self) -> str:
        if self.is_open:
            return f"{self.provider}: open at {self.private}"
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
    the recovery floor from threat-model.md, and it is not negotiable for convenience:
    anything else makes recovery depend on a second artifact that can be lost separately
    from the passphrase in the operator's head.
    """

    provider: str

    def __init__(self, home: Home):
        self.home = home

    @property
    def container(self) -> Path:
        """The file the material lives in. Its name is the backend's business."""
        raise NotImplementedError

    @abstractmethod
    def init(self, passphrase: str) -> None:
        """Create a new container. Refuses to touch an existing one."""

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
        person opens its container is a backend that fails the recovery floor
        (ADR-0017), and the abstract method is what makes that impossible to ship by
        omission. What it returns ends up in `RECOVERY.md` verbatim (recovery.py), split at
        `Recovery.opening`/`Recovery.closing` so a plugin's own steps can be rendered
        between the two rather than after both.
        """


def backend(provider: str, home: Home) -> Vault:
    """The backend a schema's `vault.provider` names.

    Which providers a build admits is settled in Nix, where the composed backend set
    derives the enum (ADR-0016). By the time a name reaches here it has already survived
    that enum, so an unknown one is a build that shipped a backend module without an
    implementation rather than an operator's typo.
    """
    from . import age, luks

    backends = {
        luks.Luks.provider: luks.Luks,
        age.AgeTarball.provider: age.AgeTarball,
    }

    if provider not in backends:
        raise VaultError(f"no implementation for vault provider '{provider}'")

    return backends[provider](home)
