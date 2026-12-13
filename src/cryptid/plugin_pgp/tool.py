"""Running `sq`, `oct`, and `gpg` through explicit, isolated invocations."""

import shlex
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .. import _plugin_io, fd_paths
from .errors import Refused


@contextmanager
def sq_home(
    *, parent: Path | None = None, prefix: str = "cryptid-pgp."
) -> Iterator[tuple[Path, Path]]:
    """Create a temporary scratch directory and an isolated `sq-home` inside it."""
    with tempfile.TemporaryDirectory(dir=parent, prefix=prefix) as scratch:
        root = Path(scratch)
        work = root / "sq-home"
        work.mkdir(mode=0o700)
        yield root, work


def invocation(home: Path, *args: str) -> list[str]:
    """One `sq` argv, with an explicit, ephemeral home — never the implicit default state."""
    return ["sq", "--home", str(home), *args]


def sq(home: Path, *args: str) -> str:
    return run(invocation(home, *args))


def oct_invocation(*args: str) -> list[str]:
    """One `oct` argv, built as a list so callers can both print and execute it."""
    return ["oct", *args]


def oct(*args: str) -> str:
    return run(oct_invocation(*args))


def gpg_invocation(home: Path, *args: str) -> list[str]:
    """Run public-only proof commands without an agent or key retrieval."""
    return [
        "gpg",
        "--no-options",
        "--homedir",
        str(home),
        "--no-autostart",
        "--no-auto-key-retrieve",
        "--batch",
        "--yes",
        "--quiet",
        *args,
    ]


def gpg(home: Path, *args: str) -> str:
    return run(gpg_invocation(home, *args))


def _failure_detail(completed: subprocess.CompletedProcess[bytes]) -> str:
    detail = completed.stderr.decode(errors="replace").strip()
    return detail or f"exited with status {completed.returncode}"


def run(argv: list[str]) -> str:
    """Run one built invocation, and hand back what it printed."""
    try:
        completed = subprocess.run(argv, capture_output=True)
    except OSError as error:
        raise Refused(f"{argv[0]}: {error}") from error

    if completed.returncode != 0:
        raise Refused(f"{shlex.join(argv)} failed: {_failure_detail(completed)}")

    return completed.stdout.decode(errors="replace")


def run_fd_paths(argv: list[str], secrets: dict[str, str]) -> str:
    """Give oct PINs through anonymous memory-backed fds rather than argv or files."""
    secret_values = list(secrets.values())
    try:
        with fd_paths.substitute(argv, secrets) as (substituted, fds):
            completed = subprocess.run(substituted, capture_output=True, pass_fds=fds)
    except OSError as error:
        raise Refused(
            _plugin_io.redact_secrets(f"{argv[0]}: {error}", secret_values)
        ) from error

    if completed.returncode != 0:
        detail = _plugin_io.redact_secrets(_failure_detail(completed), secret_values)
        cmd = _plugin_io.redact_secrets(shlex.join(substituted), secret_values)
        raise Refused(f"{cmd} failed: {detail}")

    return completed.stdout.decode(errors="replace")
