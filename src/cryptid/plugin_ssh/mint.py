"""Minting a keypair: the `ssh-keygen` invocations, where the next generation lands, and
the sequence `plan` prints around both."""

from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from .constants import KEYGEN_FLAGS, PRIVATE, PUBLIC


def mint(private: Path, algorithm: str, comment: str) -> list[list[str]]:
    """The invocations that mint a keypair. Written once, here."""
    return [
        [
            "ssh-keygen",
            "-q",
            *KEYGEN_FLAGS[algorithm],
            "-N",
            "",
            "-C",
            comment,
            "-f",
            str(private),
        ],
        ["ssh-keygen", "-y", "-f", str(private)],
        ["rm", "-f", f"{private}.pub"],
    ]


def prospective(home: Home, name: str) -> tuple[Path, Path]:
    """Where the next generation of each half would land, named as it would be named."""
    secret = home.prospective("secret", "ssh", name)
    public = home.prospective("public", "ssh", name)
    written = generations.now()

    return (
        secret / f"{written}@{generations.next_number(secret)}",
        public / f"{written}@{generations.next_number(public)}",
    )


def mint_commands(
    home: Home, name: str, attributes: dict[str, Any]
) -> list[dict[str, Any]]:
    """The mint sequence as `plan` prints it: the real one, plus its scaffolding."""
    secret, public = prospective(home, name)
    generate, derive, discard = mint(secret / PRIVATE, attributes["algorithm"], name)

    return [
        {
            "argv": ["mkdir", "-p", str(secret), str(public)],
            "summary": "the directories this generation lands in",
        },
        {
            "argv": generate,
            "summary": f"mint a fresh {attributes['algorithm']} key",
        },
        {
            "argv": derive,
            "summary": "derive its public line",
            # `ssh-keygen -y` has no `-o`; it prints to stdout, so capture it to the public file.
            "capture": str(public / PUBLIC),
        },
        {
            "argv": discard,
            "summary": (
                "discard the public sibling `ssh-keygen` insists on writing beside the "
                "private key, which would otherwise be a second copy inside the vault"
            ),
        },
    ]
