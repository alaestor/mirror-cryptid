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
import shutil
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

    filename = CONTAINER

    def __init__(self, home: Home, mapper: str = MAPPER):
        super().__init__(home)
        self.mapper = mapper

    @property
    def device(self) -> Path:
        return MAPPER_DIR / self.mapper

    @property
    def working(self) -> Path:
        """A mutable copy of the current generation, attached and mounted while open.

        LUKS mutates its container in place — the filesystem inside it is written to
        directly through the mapped device — so `self.container` (the immutable current
        generation) can never be attached to directly. `open` copies it here first; `close`
        publishes whatever this file has become as the next generation and removes it, so
        no generation directory under `vault/` is ever live-written.
        """
        return self.home.root / ".vault-work" / self.filename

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
        if self.generation is not None:
            raise VaultError("a vault already exists; nothing was overwritten")

        self.needs_root("initialize a vault")

        def seal(destination: Path) -> None:
            # Allocate first: luksFormat writes a header into a file that has to be there.
            with destination.open("wb") as container:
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
                        str(destination),
                    ],
                    passphrase,
                )
                self.attach(destination, passphrase)
                self.run(["mkfs.ext4", "-q", str(self.device)])
            finally:
                # A half-formatted header attached with nowhere mounted is not a mistake
                # `generations.stage` can see -- it is this call's own to tear down before
                # the staging directory it lives in is either committed or discarded.
                self.detach()

        self.publish(seal)

    def attach(self, path: Path, passphrase: str) -> None:
        self.run(
            ["cryptsetup", "open", "--key-file", "-", str(path), self.mapper],
            passphrase,
        )

    def detach(self) -> None:
        if self.device.exists():
            self.run(["cryptsetup", "close", self.mapper])

    def open(self, passphrase: str) -> None:
        current = self.generation
        if current is None:
            raise VaultError("no vault has been initialized; there is no vault to open")

        if self.status().is_open:
            raise VaultError("the vault is already open")

        self.needs_root("open a vault")

        # A mutable copy of the current generation, never the generation itself -- see
        # `self.working`.
        self.working.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(current.path / self.filename, self.working)

        try:
            self.attach(self.working, passphrase)
            self.home.private.mkdir(mode=0o700, exist_ok=True)
            self.run(["mount", str(self.device), str(self.home.private)])
        except BaseException:
            self.detach()
            self.working.unlink(missing_ok=True)
            raise

    def close(self) -> None:
        """Tear down whatever is actually there, including a half-open vault.

        A working copy still on disk with nothing mounted or attached is a `close` that
        published nothing before something failed, or was interrupted -- the copy holds
        whatever mutations happened while the vault was open, so a retry has to reach
        `publish` again rather than returning early because there is nothing left to tear
        down at the kernel level.
        """
        mounted = self.is_mounted()
        attached = self.device.exists()
        pending = self.working.exists()

        if not (mounted or attached or self.home.private.is_dir() or pending):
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

        if self.working.exists():
            self.publish(lambda destination: shutil.copyfile(self.working, destination))
            self.working.unlink()

    def status(self) -> Status:
        mounted = self.device.exists() and self.is_mounted()
        current = self.generation

        return Status(
            provider=self.provider,
            is_open=mounted,
            container=current.path / self.filename if current is not None else None,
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

        current = self.generation
        if current is None:
            raise VaultError(
                "no vault has been initialized; there is no vault to rekey"
            )

        if self.status().is_open:
            raise VaultError("close the vault before changing its passphrase")

        def seal(destination: Path) -> None:
            shutil.copyfile(current.path / self.filename, destination)
            # Batch mode reads the current passphrase up to the newline, then the
            # replacement to end of input. Same equivalence as everywhere else: no
            # trailing newline.
            self.run(
                ["cryptsetup", "luksChangeKey", "--batch-mode", str(destination)],
                f"{passphrase}\n{replacement}",
            )

        self.publish(seal)

    def recovery(self) -> Recovery:
        """`cryptsetup open`, a mount, and the reverse. The same thing cryptid does."""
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
                    title="Copy the container and open it",
                    body=(
                        f"{self.container} is a LUKS2 container in a plain file, "
                        "attached and mounted directly by nothing else -- copying it "
                        "first is what keeps it exactly as it was if this attempt is "
                        "abandoned partway. Attaching and mounting the copy needs root, "
                        "and asks for the vault passphrase at the prompt; nothing else "
                        "unlocks it, and there is no key file to find."
                    ),
                    commands=(
                        Command(
                            ("cp", str(self.container), str(self.working)),
                            "a copy to attach, never the container itself",
                        ),
                        Command(
                            (
                                "sudo",
                                "cryptsetup",
                                "open",
                                str(self.working),
                                self.mapper,
                            ),
                            "attach the copy, typing the passphrase when asked",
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
                        "once whatever is inside no longer needs the container open, and "
                        "keep the copy afterwards -- it is the new container, to be filed "
                        "away as the next generation under vault/ by hand."
                    ),
                    commands=(
                        Command(("sudo", "umount", str(self.home.private))),
                        Command(("sudo", "cryptsetup", "close", self.mapper)),
                    ),
                ),
            ],
        )
