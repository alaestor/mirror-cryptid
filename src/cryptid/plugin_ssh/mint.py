"""Minting a keypair: the `ssh-keygen` invocations, where the next generation lands, and
the sequence `plan` prints around both."""

from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from .constants import KEYGEN_FLAGS, PRIVATE, PUBLIC


def mint(private: Path, algorithm: str, comment: str) -> list[list[str]]:
    """The invocations that mint a keypair. Written once, here.

    `apply` runs these and `plan` prints them, from this one function, so the two spellings
    of the same sequence cannot drift (ADR-0003/ADR-0031). Two things about this sequence
    are not like `age`'s, and both are `ssh-keygen`'s doing rather than choices:

    - `ssh-keygen` writes `<f>` *and* `<f>.pub`, in one directory, with no flag to separate
      them. This plugin's two halves live in two trees, so the public sibling lands inside
      the vault and has to be removed there — the third command below, which `plan` prints
      because it is real work and an operator reading the plan should see it happen.
    - `-y` prints the public line on stdout and has no `-o`, unlike `age-keygen -y`, so the
      second command carries a declared output disposition (ADR-0051) rather than a `-o`
      flag of its own; `apply` writes what it captures, and `plan`/`explain` render the same
      disposition as the redirect a person would type.

    `-N ""` is deliberate: the vault is this material's confidentiality boundary
    (threat-model.md), and a passphrase on the key file would be a second secret nothing
    manages, prompts for, or could recover.
    """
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
            # `ssh-keygen -y` has no `-o`; it prints the line to stdout, so the redirect
            # that lands it at the real path is a declared disposition rather than
            # something `apply` does invisibly (ADR-0051).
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
