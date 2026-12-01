"""The age-encrypted-tarball backend: no root, and recovery is one pipeline."""

import getpass
import os
import pty
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path

from .home import Home
from . import vault_manual
from .manual import Step
from .vault import (
    Recovery,
    Status,
    Vault,
    VaultError,
    validate_passphrase,
    with_vault_passphrase,
)

CONTAINER = "vault.age"

# How many times each `age` mode asks for the passphrase. Encryption asks twice because it
PROMPTS = {"encrypt": 2, "decrypt": 1}


class AgeTarball(Vault):
    provider = "age-tarball"

    filename = CONTAINER

    def __init__(self, home: Home, prompt: Callable[[str], str] = getpass.getpass):
        super().__init__(home)
        # Only ever set between this process's own `open` and `close`. See the docstring.
        self._passphrase: str | None = None
        # A process that did not open the vault asks for the passphrase itself, at close.
        self.prompt = prompt

    def run(self, argv: list[str]) -> subprocess.CompletedProcess:
        """Invoke a pinned tool that has no passphrase to be told."""
        try:
            completed = subprocess.run(argv, capture_output=True)
        except OSError as error:
            raise VaultError(f"{argv[0]}: {error}") from error

        if completed.returncode != 0:
            detail = completed.stderr.decode(errors="replace").strip()
            raise VaultError(f"{argv[0]}: {detail or completed.returncode}")

        return completed

    def age(self, argv: list[str], passphrase: str, prompts: int) -> None:
        """Invoke `age`, typing the passphrase at a pty rather than putting it in argv."""
        validate_passphrase(passphrase)

        controlling, terminal = pty.openpty()

        try:
            process = subprocess.Popen(
                argv,
                stdin=terminal,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
        except OSError as error:
            os.close(controlling)
            raise VaultError(f"{argv[0]}: {error}") from error
        finally:
            # The child holds its own copy; keeping ours open would hold the line up.
            os.close(terminal)

        try:
            # Canonical mode queues these whether or not `age` has reached its prompt yet,
            os.write(controlling, (f"{passphrase}\n" * prompts).encode())
            _, stderr = process.communicate()
        finally:
            os.close(controlling)

        if process.returncode != 0:
            detail = stderr.decode(errors="replace").strip()
            raise VaultError(f"age: {detail or process.returncode}")

    def work(self) -> tempfile.TemporaryDirectory:
        """Scratch beside the container, so the commit at the end is a rename."""
        return tempfile.TemporaryDirectory(dir=self.home.root, prefix=".vault-work.")

    def seal(self, contents: Path, passphrase: str, destination: Path) -> None:
        """Tar `contents`, encrypt it, and write the result to `destination`."""
        validate_passphrase(passphrase)
        with self.work() as directory:
            work = Path(directory)
            tarball, sealed = work / "vault.tar", work / "vault.age"

            self.run(["tar", "-cf", str(tarball), "-C", str(contents), "."])
            self.age(
                ["age", "--passphrase", "-o", str(sealed), str(tarball)],
                passphrase,
                PROMPTS["encrypt"],
            )
            self.verify(sealed, passphrase)

            # `destination` is beside `vault/`'s other generations, on the same
            os.replace(sealed, destination)

    def verify(self, source: Path, passphrase: str) -> None:
        """Read and authenticate the whole archive without saving any plaintext."""
        self.age(["age", "--decrypt", str(source)], passphrase, PROMPTS["decrypt"])

    def unseal(self, source: Path, contents: Path, passphrase: str) -> None:
        """Decrypt `source` and extract it into `contents`, which must exist."""
        with self.work() as directory:
            work = Path(directory)
            tarball = work / "vault.tar"

            self.age(
                ["age", "--decrypt", "-o", str(tarball), str(source)],
                passphrase,
                PROMPTS["decrypt"],
            )
            # `-p` because the archive's modes are the point: an unprivileged extract would
            self.run(["tar", "-xpf", str(tarball), "-C", str(contents)])

    def init(self, passphrase: str) -> None:
        if self.generation is not None:
            raise VaultError("a vault already exists; nothing was overwritten")

        # An empty vault is an empty tarball, so there is no format-specific empty case.
        with self.work() as empty:
            self.publish(
                lambda destination: self.seal(Path(empty), passphrase, destination)
            )

    def open(self, passphrase: str) -> None:
        current = self.generation
        if current is None:
            raise VaultError("no vault has been initialized; there is no vault to open")

        if self.status().is_open:
            raise VaultError("the vault is already open")

        self.home.private.mkdir(mode=0o700)

        try:
            self.unseal(current.path / self.filename, self.home.private, passphrase)
        except BaseException:
            # A wrong passphrase must not leave a `private/` behind that every later
            # `vault_is_open` check would read as an open vault.
            shutil.rmtree(self.home.private, ignore_errors=True)
            raise

        self._passphrase = passphrase

    def close(self) -> None:
        if not self.status().is_open:
            return

        passphrase = self._passphrase
        if passphrase is None:
            # Closing is not a passphrase change. Authenticate to the prior generation
            # rather than letting a typo become the passphrase for the next one.
            def verify_current(candidate: str) -> str:
                self.verify(self.container, candidate)
                return candidate

            passphrase = with_vault_passphrase(
                verify_current, self.prompt, f"passphrase for {self.filename}: "
            )

        self.publish(
            lambda destination: self.seal(self.home.private, passphrase, destination)
        )

        # Only once the material is committed to a published generation is deleting it
        shutil.rmtree(self.home.private)
        self._passphrase = None

    def status(self) -> Status:
        # `private/` arrives with the vault and leaves with it, so the directory is the
        is_open = self.home.vault_is_open
        current = self.generation

        return Status(
            provider=self.provider,
            is_open=is_open,
            container=current.path / self.filename if current is not None else None,
            private=self.home.private if is_open else None,
        )

    def rekey(self, passphrase: str, replacement: str) -> None:
        current = self.generation
        if current is None:
            raise VaultError(
                "no vault has been initialized; there is no vault to rekey"
            )

        # Rekeying an open vault would leave `close` holding the passphrase it was opened
        if self.status().is_open:
            raise VaultError("close the vault before changing its passphrase")

        with self.work() as directory:
            contents = Path(directory)
            self.unseal(current.path / self.filename, contents, passphrase)
            self.publish(
                lambda destination: self.seal(contents, replacement, destination)
            )

    def recovery(self) -> Recovery:
        """Decrypt, extract, and the reverse. No root, no loop device, no mapper."""
        if self.generation is None:
            return Recovery(
                opening=[
                    Step(
                        title="Nothing has been created yet",
                        body=(
                            "No vault has ever been initialized, so there is no "
                            "container to open and nothing here to recover."
                        ),
                    )
                ],
                closing=[],
            )

        return Recovery(
            opening=[
                Step(
                    title="Decrypt and unpack the container",
                    body=(
                        "Run this block as one command. It asks for the vault passphrase, "
                        "extracts into private staging, then publishes private/. A failure "
                        "retains staging for inspection. Stop other vault users first. "
                        "Native requirements: age, tar, coreutils, and flock."
                    ),
                    commands=(vault_manual.age_open(self.home.root, self.container),),
                ),
            ],
            closing=[
                Step(
                    title="Put it away again",
                    body=(
                        "Run this block as one command. Encryption asks for the new "
                        "passphrase twice; verification asks for it again. Only a verified "
                        "round trip publishes a fresh immutable generation. Plaintext is "
                        "deleted only after publication succeeds. Any failure retains the "
                        "private tree and leaves previous generations unchanged. All "
                        "generations are retained; no automatic pruning runs here."
                    ),
                    commands=(vault_manual.age_close(self.home.root),),
                ),
            ],
        )
