"""Minting a keypair: the `age-keygen` invocations, where the next generation lands, and
the sequence `plan` prints around both."""

from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from .constants import IDENTITY, KEYGEN_FLAG, RECIPIENT


def mint(identity: Path, recipient: Path, algorithm: str) -> list[list[str]]:
    """The invocations that mint a keypair. Written once, here.

    `apply` runs these and `plan` prints them, from this one function, so the two spellings
    of the same sequence cannot drift (ADR-0003/ADR-0031). Unlike `sq`, `age-keygen` carries
    no implicit state to isolate with a scratch home: it reads nothing and writes exactly
    the file it is told to.
    """
    return [
        ["age-keygen", *KEYGEN_FLAG[algorithm], "-o", str(identity)],
        # A second, explicit derivation rather than parsing the first command's stderr
        # prose: the public half becomes a real file the same way `sq key delete` makes
        # `pgp`'s certificate a real file instead of a remembered string.
        ["age-keygen", "-y", "-o", str(recipient), str(identity)],
    ]


def prospective(home: Home, name: str) -> tuple[Path, Path]:
    """Where the next generation of each half would land, named as it would be named."""
    secret = home.prospective("secret", "age", name)
    public = home.prospective("public", "age", name)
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
    generate, derive = mint(
        secret / IDENTITY, public / RECIPIENT, attributes["algorithm"]
    )

    return [
        {
            "argv": ["mkdir", "-p", str(secret), str(public)],
            "summary": "the directories this generation lands in",
        },
        {
            "argv": generate,
            "summary": f"mint a fresh {attributes['algorithm']} identity",
        },
        {"argv": derive, "summary": "derive its recipient"},
    ]
