"""The LUKS file-container backend: the default, for its maturity.

A file, not a partition. `cryptsetup` attaches the loop device itself, so opening is
`luksOpen` plus a mount and closing is the reverse, which is exactly what the legacy
scripts did with VeraCrypt and exactly what needs root here as it did there.

Passphrases reach `cryptsetup` on stdin and never in argv, where every process on the
machine could read them. `--key-file -` is the flag that does it, and it is a passphrase
path rather than a keyfile path: cryptsetup takes the bytes as typed, so the passphrase is
written with **no trailing newline** or the key material silently differs from what an
operator types at the interactive prompt. That equivalence is what keeps RECOVERY.md's
`cryptsetup open vault.img` instruction honest, and it is verified against the pinned
version rather than trusted. See docs/tooling.md.

> RISK, accepted not solved: the LUKS header is small, critical, and its loss is
> unrecoverable. Passphrase-plus-app-home does not cover it. Nothing here mitigates that;
> the failure is at least legible when it happens, since `cryptsetup` says so plainly.
"""

import os
import subprocess
from pathlib import Path

from .home import Home
from .manual import Command, Step
from .vault import Recovery, Status, Vault, VaultError

CONTAINER = "vault.img"

# What `cryptsetup open` calls the decrypted device. RECOVERY.md names this, so it is
# fixed and boring rather than computed.
MAPPER = "cryptid-vault"

# Where the kernel puts the decrypted device and what it says about mounts. Named here so
# a test can point them somewhere harmless without root.
MAPPER_DIR = Path("/dev/mapper")
MOUNTS = Path("/proc/self/mounts")

# The vault holds hundreds of kilobytes; the ISO leaves roughly 400 MB. This is slack, not
# a sizing decision anything depends on.
SIZE = 128 * 1024 * 1024


class Luks(Vault):
    provider = "luks"

    def __init__(self, home: Home, mapper: str = MAPPER):
        super().__init__(home)
        self.mapper = mapper

    @property
    def container(self) -> Path:
        return self.home.root / CONTAINER

    @property
    def device(self) -> Path:
        return MAPPER_DIR / self.mapper

    def run(
        self, argv: list[str], passphrase: str | None = None
    ) -> subprocess.CompletedProcess:
        """Invoke a pinned tool, with any passphrase on stdin and never in argv."""
        stdin = None if passphrase is None else passphrase.encode()

        try:
            completed = subprocess.run(argv, input=stdin, capture_output=True)
        except OSError as error:
            raise VaultError(f"{argv[0]}: {error}") from error

        if completed.returncode != 0:
            detail = completed.stderr.decode(errors="replace").strip()
            command = " ".join(argv[:2])
            raise VaultError(f"{command}: {detail or completed.returncode}")

        return completed

    def needs_root(self, verb: str) -> None:
        """Device-mapper and mount are root's, and saying so beats an opaque EPERM."""
        if os.geteuid() != 0:
            raise VaultError(
                f"the luks backend needs root to {verb} (device-mapper, mount)"
            )

    def init(self, passphrase: str) -> None:
        if self.container.exists():
            raise VaultError(
                f"{self.container} already exists; nothing was overwritten"
            )

        self.needs_root("initialize a vault")

        # Allocate first: luksFormat writes a header into a file that has to be there.
        with self.container.open("wb") as container:
            container.truncate(SIZE)

        try:
            self.run(
                [
                    "cryptsetup",
                    "luksFormat",
                    "--type",
                    "luks2",
                    "--batch-mode",
                    "--key-file",
                    "-",
                    str(self.container),
                ],
                passphrase,
            )
            self.attach(passphrase)
            self.run(["mkfs.ext4", "-q", str(self.device)])
        except BaseException:
            # A half-made vault is worse than none: an operator cannot tell it from a real
            # one, and it holds nothing.
            self.detach()
            self.container.unlink(missing_ok=True)
            raise

        self.detach()

    def attach(self, passphrase: str) -> None:
        self.run(
            ["cryptsetup", "open", "--key-file", "-", str(self.container), self.mapper],
            passphrase,
        )

    def detach(self) -> None:
        if self.device.exists():
            self.run(["cryptsetup", "close", self.mapper])

    def open(self, passphrase: str) -> None:
        if not self.container.exists():
            raise VaultError(
                f"{self.container} does not exist; there is no vault to open"
            )

        if self.status().is_open:
            raise VaultError("the vault is already open")

        self.needs_root("open a vault")
        self.attach(passphrase)

        try:
            self.home.private.mkdir(mode=0o700, exist_ok=True)
            self.run(["mount", str(self.device), str(self.home.private)])
        except BaseException:
            self.detach()
            raise

    def close(self) -> None:
        """Tear down whatever is actually there, including a half-open vault."""
        mounted = self.is_mounted()
        attached = self.device.exists()

        if not (mounted or attached or self.home.private.is_dir()):
            return

        self.needs_root("close a vault")

        if mounted:
            self.run(["umount", str(self.home.private)])

        self.detach()

        if self.home.private.is_dir():
            self.home.private.rmdir()

        # Closed is a claim about the machine, not about what this process just ran.
        if self.is_mounted() or self.device.exists():
            raise VaultError("the vault is still open after being closed")

    def status(self) -> Status:
        mounted = self.device.exists() and self.is_mounted()

        return Status(
            provider=self.provider,
            is_open=mounted,
            container=self.container,
            private=self.home.private if mounted else None,
        )

    def is_mounted(self) -> bool:
        """Read the kernel's mount table rather than trusting a directory's existence."""
        target = str(self.home.private.resolve())

        try:
            mounts = MOUNTS.read_text()
        except OSError as error:
            raise VaultError(f"cannot read the mount table: {error}") from error

        return any(
            line.split(" ")[1] == target for line in mounts.splitlines() if " " in line
        )

    def rekey(self, passphrase: str, replacement: str) -> None:
        if "\n" in passphrase or "\n" in replacement:
            raise VaultError("a passphrase may not contain a newline")

        # Batch mode reads the current passphrase up to the newline, then the replacement
        # to end of input. Same equivalence as everywhere else: no trailing newline.
        self.run(
            [
                "cryptsetup",
                "luksChangeKey",
                "--batch-mode",
                str(self.container),
            ],
            f"{passphrase}\n{replacement}",
        )

    def recovery(self) -> Recovery:
        """`cryptsetup open`, a mount, and the reverse. The same thing cryptid does."""
        return Recovery(
            opening=[
                Step(
                    title="Open the encrypted container",
                    body=(
                        f"{self.container} is a LUKS2 container in a plain file. "
                        "Attaching it and mounting it needs root, and asks for the vault "
                        "passphrase at the prompt; nothing else unlocks it, and there is "
                        "no key file to find."
                    ),
                    commands=(
                        Command(
                            (
                                "sudo",
                                "cryptsetup",
                                "open",
                                str(self.container),
                                self.mapper,
                            ),
                            "attach it, typing the passphrase when asked",
                        ),
                        Command(
                            ("sudo", "mkdir", "-p", str(self.home.private)),
                            "somewhere to mount it",
                        ),
                        Command(
                            (
                                "sudo",
                                "mount",
                                str(self.device),
                                str(self.home.private),
                            ),
                            "mount the decrypted filesystem",
                        ),
                    ),
                ),
            ],
            closing=[
                Step(
                    title="Put it away again",
                    body=(
                        "Unmount before detaching, or the filesystem is torn out from "
                        "under itself. Neither step asks for the passphrase. Do this only "
                        "once whatever is inside no longer needs the container open."
                    ),
                    commands=(
                        Command(("sudo", "umount", str(self.home.private))),
                        Command(("sudo", "cryptsetup", "close", self.mapper)),
                    ),
                ),
            ],
        )
