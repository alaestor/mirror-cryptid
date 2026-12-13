"""The LUKS file-container backend: the default, for its maturity."""

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

from .home import Home
from . import vault_manual
from .manual import Step
from .vault import Recovery, Status, Vault, VaultError, digest, validate_passphrase

CONTAINER = "vault.img"

# Base name `cryptsetup open` uses for the decrypted device, suffixed per home.
MAPPER = "cryptid-vault"

# Kernel paths for the mapped device, active mounts, and block device metadata.
MAPPER_DIR = Path("/dev/mapper")
MOUNTS = Path("/proc/self/mounts")
SYS_DEV_BLOCK = Path("/sys/dev/block")

# Fixed container size (128 MiB): plenty of headroom for small key material.
SIZE = 128 * 1024 * 1024


class Luks(Vault):
    provider = "luks"

    filename = CONTAINER

    def __init__(self, home: Home, mapper: str | None = None):
        super().__init__(home)
        identity = hashlib.sha256(os.fsencode(home.root.resolve())).hexdigest()[:16]
        self.mapper = mapper if mapper is not None else f"{MAPPER}-{identity}"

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

    def check_init(self) -> None:
        super().check_init()
        self.needs_root("initialize a vault")
        self.require_closed_image()

    def check_open(self) -> None:
        super().check_open()
        self.require_closed_image()
        if self.home.private.exists() or self.home.private.is_symlink():
            raise VaultError(
                "private/ exists without a vault mount; inspect it before opening"
            )
        self.needs_root("open a vault")

    def check_rekey(self) -> None:
        super().check_rekey()
        self.require_closed_image()

    def init(self, passphrase: str) -> None:
        validate_passphrase(passphrase)
        self.check_init()

        def seal(destination: Path) -> None:
            # Allocate first: luksFormat writes a header into a file that has to be there.
            with destination.open("wb") as container:
                container.truncate(SIZE)

            attached = False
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
                attached = True
                self.run(["mkfs.ext4", "-q", "-E", "root_perms=0700", str(self.device)])
            finally:
                # A half-formatted header attached with nowhere mounted must be detached
                # before raising, since `generations.stage` only removes directory trees.
                if attached:
                    self.detach(destination)

        self.publish(seal)

    def attach(self, path: Path, passphrase: str) -> None:
        validate_passphrase(passphrase)
        if self.device.exists():
            raise VaultError(
                f"mapper {self.mapper} already exists; nothing was attached"
            )
        self.run(
            ["cryptsetup", "open", "--key-file", "-", str(path), self.mapper],
            passphrase,
        )

    def mapping_backing(self) -> Path:
        """Resolve the mapping's single loop backing file from the kernel, not a record."""
        try:
            device = self.device.stat().st_rdev
            slaves = SYS_DEV_BLOCK / f"{os.major(device)}:{os.minor(device)}" / "slaves"
            entries = list(slaves.iterdir())
            if len(entries) != 1:
                raise ValueError("expected one loop device")
            return Path((entries[0] / "loop" / "backing_file").read_text().rstrip("\n"))
        except (OSError, ValueError) as error:
            raise VaultError(
                f"cannot establish ownership of mapper {self.mapper}: {error}"
            ) from error

    def require_owned(self, expected: Path) -> None:
        if self.mapping_backing().resolve() != expected.resolve():
            raise VaultError(
                f"mapper {self.mapper} belongs to another image; refusing cleanup"
            )

    def detach(self, expected: Path | None = None) -> None:
        if self.device.exists():
            self.require_owned(self.working if expected is None else expected)
            self.run(["cryptsetup", "close", self.mapper])

    def open(self, passphrase: str) -> None:
        validate_passphrase(passphrase)
        self.check_open()
        current = self.generation
        assert current is not None
        # Protect legacy filesystems too, including the interval before chmod on
        # the mounted root. The app home is not a deployment directory.
        self.home.root.chmod(0o700)

        # A mutable copy of the current generation, never the generation itself -- see
        # `self.working`.
        self.working.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        image = current.path / self.filename
        with self.working.open("xb") as destination:
            try:
                os.fchmod(destination.fileno(), 0o600)
                with image.open("rb") as source:
                    shutil.copyfileobj(source, destination)
            except BaseException:
                self.working.unlink()
                raise

        attached = False
        created_mountpoint = False
        try:
            self.attach(self.working, passphrase)
            attached = True
            self.home.private.mkdir(mode=0o700)
            created_mountpoint = True
            self.run(["mount", str(self.device), str(self.home.private)])
            self.home.private.chmod(0o700)
            if self.home.private.stat().st_mode & 0o777 != 0o700:
                raise VaultError("mounted vault root is not private")
        except BaseException:
            if attached:
                self.unmount_owned()
                self.detach()
            if not self.is_mounted():
                if created_mountpoint and not any(self.home.private.iterdir()):
                    self.home.private.rmdir()
                # A mount attempt can change filesystem bytes. Preserve changed images
                # for explicit close, but don't let a wrong passphrase consume history.
                if not self.device.exists() and digest(self.working) == digest(image):
                    self.working.unlink()
            raise

    def require_closed_image(self) -> None:
        if self.working.exists() or self.device.exists() or self.is_mounted():
            raise VaultError(
                f"vault has pending or attached state; run vault close before opening "
                f"or rekeying; working image preserved at {self.working}"
            )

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

        self.unmount_owned()
        self.detach()

        if self.home.private.is_dir():
            try:
                self.home.private.rmdir()
            except OSError as error:
                raise VaultError(
                    f"cannot remove the vault's mount point: {error}"
                ) from error

        # Closed is a claim about the machine, not about what this process just ran.
        if self.is_mounted() or self.device.exists():
            raise VaultError("the vault is still open after being closed")

        if self.working.exists():
            self.publish(lambda destination: shutil.copyfile(self.working, destination))
            self.working.unlink()
            try:
                self.working.parent.rmdir()
            except OSError:
                pass

    def unmount_owned(self) -> None:
        source = self.mounted_source()
        if source is None:
            return
        if not self.is_mapper_source(source):
            raise VaultError(
                "private mount does not belong to this vault; refusing cleanup"
            )
        self.require_owned(self.working)
        self.run(["umount", str(self.home.private)])

    def status(self) -> Status:
        source = self.mounted_source()
        mounted = source is not None and self.is_mapper_source(source)
        current = self.generation
        warnings: tuple[str, ...] = ()
        if source is not None and not mounted:
            warnings = (
                f"private mountpoint {self.home.private} is occupied by foreign source '{source}'",
            )

        return Status(
            provider=self.provider,
            is_open=mounted,
            container=current.path / self.filename if current is not None else None,
            private=self.home.private if mounted else None,
            attached=self.device.exists(),
            pending=self.working if self.working.exists() else None,
            warnings=warnings,
        )

    def is_mounted(self) -> bool:
        return self.mounted_source() is not None

    def is_mapper_source(self, source: str) -> bool:
        try:
            return Path(source).samefile(self.device)
        except OSError:
            return False

    def mounted_source(self) -> str | None:
        """Read the kernel's mount table rather than trusting a directory's existence."""
        target = str(self.home.private.resolve())

        try:
            mounts = MOUNTS.read_text()
        except OSError as error:
            raise VaultError(f"cannot read the mount table: {error}") from error

        def unescape(field: str) -> str:
            return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), field)

        # An overmount is listed after the mount it obscures. Close and status must
        # inspect the filesystem that the path actually exposes, not the one below it.
        for line in reversed(mounts.splitlines()):
            fields = line.split()
            if len(fields) >= 2 and unescape(fields[1]) == target:
                return unescape(fields[0])
        return None

    def rekey(self, passphrase: str, replacement: str) -> None:
        validate_passphrase(passphrase)
        validate_passphrase(replacement)
        self.check_rekey()
        current = self.generation
        assert current is not None

        def seal(destination: Path) -> None:
            try:
                shutil.copyfile(current.path / self.filename, destination)
            except OSError as error:
                raise VaultError(
                    f"cannot copy the vault image for rekeying: {error}"
                ) from error
            # Batch mode reads the current passphrase up to the newline, then the replacement.
            self.run(
                ["cryptsetup", "luksChangeKey", "--batch-mode", str(destination)],
                f"{passphrase}\n{replacement}",
            )
            self.run(
                [
                    "cryptsetup",
                    "open",
                    "--test-passphrase",
                    "--key-file",
                    "-",
                    str(destination),
                ],
                replacement,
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
                        "Run this block as one command. It creates private working "
                        "directories and opens a copy, never the immutable container. "
                        "cryptsetup asks for the passphrase. Existing working data or a "
                        "mapper collision stops it before replacement. On failure, preserve "
                        "the working image and inspect attachment state before retrying. "
                        "Native requirements: cryptsetup, util-linux, coreutils, diffutils (cmp), and awk. "
                        "Run as the home owner (use root for a root-owned home); "
                        "a non-root invocation also needs sudo."
                    ),
                    commands=(
                        vault_manual.luks_open(
                            self.home.root, self.container, self.mapper
                        ),
                    ),
                ),
            ],
            closing=[
                Step(
                    title="Put it away again",
                    body=(
                        "Stop all users of the mounted filesystem, then run this block "
                        "as one command. It checks attachment and mount ownership before "
                        "detaching. It verifies a staged copy and publishes a fresh "
                        "immutable generation with metadata before removing the working "
                        "image. On failure, keep the working image and retry this closing "
                        "block after inspecting the reported problem. All previous "
                        "generations remain available."
                    ),
                    commands=(vault_manual.luks_close(self.home.root, self.mapper),),
                ),
            ],
        )
