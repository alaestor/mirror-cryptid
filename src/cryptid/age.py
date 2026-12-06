"""The age-encrypted-tarball backend: no root, and recovery is one pipeline."""

import errno
import getpass
import os
import pty
import shutil
import subprocess
import tempfile
import termios
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import BinaryIO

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

# How many times each `age` mode asks for the passphrase (encryption confirms it twice).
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

    @contextmanager
    def age_process(
        self,
        argv: list[str],
        passphrase: str,
        prompts: int,
        *,
        stdout: int = subprocess.DEVNULL,
        pass_fds: tuple[int, ...] = (),
    ) -> Iterator[subprocess.Popen[bytes]]:
        """Type into a private PTY; the archive travels on a separate descriptor."""
        validate_passphrase(passphrase)
        line = passphrase.encode() + b"\n"
        if len(line) * prompts > 4096:
            raise VaultError("the age vault passphrase is too long for its terminal")
        # Diagnostics have a separate anonymous file so they cannot block the data pipe.
        with tempfile.TemporaryFile() as errors:
            controlling, terminal = pty.openpty()
            try:
                attrs = termios.tcgetattr(terminal)
                attrs[3] &= ~termios.ECHO
                termios.tcsetattr(terminal, termios.TCSANOW, attrs)
                try:
                    process = subprocess.Popen(
                        argv,
                        stdin=terminal,
                        stdout=stdout,
                        stderr=errors,
                        pass_fds=pass_fds,
                        start_new_session=True,
                    )
                finally:
                    os.close(terminal)

                with process:
                    try:
                        try:
                            data = memoryview(line * prompts)
                            while data:
                                written = os.write(controlling, data)
                                if not written:
                                    raise VaultError(
                                        "age: could not write to the terminal"
                                    )
                                data = data[written:]
                        except OSError as error:
                            if error.errno != errno.EIO:
                                raise
                            process.wait()
                            errors.seek(0)
                            self.check("age", process.returncode, errors.read())
                            raise VaultError(f"age: {error}") from error
                        yield process
                    except BaseException:
                        process.kill()
                        raise
            except OSError as error:
                raise VaultError(f"age: {error}") from error
            finally:
                os.close(controlling)

            errors.seek(0)
            self.check("age", process.returncode, errors.read())

    @staticmethod
    def check(tool: str, code: int, stderr: bytes) -> None:
        if code:
            detail = stderr.decode(errors="replace").strip()
            raise VaultError(f"{tool}: {detail or code}")

    def age(
        self,
        argv: list[str],
        passphrase: str,
        prompts: int,
        *,
        pass_fds: tuple[int, ...] = (),
    ) -> None:
        with self.age_process(argv, passphrase, prompts, pass_fds=pass_fds):
            pass

    def encrypt(self, source: BinaryIO, destination: Path, passphrase: str) -> None:
        pipe = source.fileno()
        self.age(
            ["age", "--passphrase", "-o", str(destination), f"/proc/self/fd/{pipe}"],
            passphrase,
            PROMPTS["encrypt"],
            pass_fds=(pipe,),
        )

    def decrypt(
        self, source: Path, passphrase: str
    ) -> AbstractContextManager[subprocess.Popen[bytes]]:
        return self.age_process(
            ["age", "--decrypt", str(source)],
            passphrase,
            PROMPTS["decrypt"],
            stdout=subprocess.PIPE,
        )

    def work(self) -> tempfile.TemporaryDirectory:
        """Scratch beside the container, so the commit at the end is a rename."""
        return tempfile.TemporaryDirectory(dir=self.home.root, prefix=".vault-work.")

    def seal(self, contents: Path, passphrase: str, destination: Path) -> None:
        """Stream the archive straight to encryption, without a plaintext tar file."""
        validate_passphrase(passphrase)
        with tempfile.TemporaryFile() as errors:
            try:
                process = subprocess.Popen(
                    ["tar", "-cf", "-", "-C", str(contents), "."],
                    stdout=subprocess.PIPE,
                    stderr=errors,
                )
            except OSError as error:
                raise VaultError(f"tar: {error}") from error
            with process:
                assert process.stdout is not None
                self.encrypt(process.stdout, destination, passphrase)
            errors.seek(0)
            self.check("tar", process.returncode, errors.read())
        self.verify(destination, passphrase)

    def verify(self, source: Path, passphrase: str) -> None:
        """Read and authenticate the whole archive without saving any plaintext."""
        self.age(["age", "--decrypt", str(source)], passphrase, PROMPTS["decrypt"])

    def unseal(self, source: Path, contents: Path, passphrase: str) -> None:
        """Extract into staging; authenticate the whole stream before publication."""
        with self.decrypt(source, passphrase) as process:
            assert process.stdout is not None
            with process.stdout as data:
                try:
                    unpack = subprocess.run(
                        ["tar", "--no-same-owner", "-xpf", "-", "-C", str(contents)],
                        stdin=data,
                        capture_output=True,
                    )
                except OSError as error:
                    raise VaultError(f"tar: {error}") from error
                # tar can stop at its end marker before age has verified its last chunk.
                while data.read(65536):
                    pass
        self.check("tar", unpack.returncode, unpack.stderr)
        self.restrict(contents)

    @staticmethod
    def restrict(contents: Path) -> None:
        """Keep extracted content private, even when tar restores permissive modes."""
        # GNU chmod -R doesn't follow symlinks found during traversal.
        result = subprocess.run(
            ["chmod", "-R", "go-rwx", "--", str(contents)], capture_output=True
        )
        AgeTarball.check("chmod", result.returncode, result.stderr)
        contents.chmod(0o700)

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

        if self.home.private.exists() or self.home.private.is_symlink():
            raise VaultError(
                "private/ already exists; inspect it before opening the vault"
            )
        with self.work() as directory:
            contents = Path(directory) / "private"
            contents.mkdir(mode=0o700)
            self.unseal(current.path / self.filename, contents, passphrase)
            os.replace(contents, self.home.private)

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

        # Only once the material is committed to a published generation is deleting `private/` safe.
        shutil.rmtree(self.home.private)
        self._passphrase = None

    def status(self) -> Status:
        # `private/` arrives with the vault and leaves with it, so its presence means the vault is open.
        is_open = self.home.vault_is_open
        current = self.generation
        staging = sorted(
            path
            for pattern in (".vault-work.*", ".vault-open.*")
            for path in self.home.root.glob(pattern)
            if path.is_dir() and not path.is_symlink()
        )

        return Status(
            provider=self.provider,
            is_open=is_open,
            container=current.path / self.filename if current is not None else None,
            private=self.home.private if is_open else None,
            warnings=tuple(
                f"warning: vault staging may contain plaintext at {path}; "
                "inspect after confirming no vault operation is running"
                for path in staging
            ),
        )

    def rekey(self, passphrase: str, replacement: str) -> None:
        current = self.generation
        if current is None:
            raise VaultError(
                "no vault has been initialized; there is no vault to rekey"
            )

        # Rekeying an open vault would leave `close` holding the passphrase it was opened with.
        if self.status().is_open:
            raise VaultError("close the vault before changing its passphrase")

        validate_passphrase(replacement)

        def reseal(destination: Path) -> None:
            with self.decrypt(current.path / self.filename, passphrase) as process:
                assert process.stdout is not None
                with process.stdout as data:
                    self.encrypt(data, destination, replacement)
            self.verify(destination, replacement)

        self.publish(reseal)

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
                        "Native requirements: Bash, age, GNU tar, coreutils, and flock."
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
