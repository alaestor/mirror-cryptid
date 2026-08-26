"""Minting a certify-only primary: the `sq` invocations, where the next generation lands,
and the sequence `plan` prints around both."""

from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from . import tool
from .constants import CERT, CIPHER_SUITES, KEY, PRINTED_HOME, REVOCATION


def mint(
    tool_home: Path,
    key: Path,
    certificate: Path,
    revocation: Path,
    attributes: dict[str, Any],
    identities: list[str],
) -> list[list[str]]:
    """The `sq` invocations that mint a certify-only primary. Written once, here.

    `apply` runs these and `plan` prints them, from this one function, because two
    spellings of the same sequence is exactly the drift ADR-0004 is about. There is no
    branch in it: the same state produces the same words every time, which is what makes
    the printed sequence a promise rather than an illustration (ADR-0003).
    """
    generate = [
        "key",
        "generate",
        "--own-key",
        "--without-password",
        # A certify-only primary: no subkeys at all. `sq` adds signing, authentication,
        # and encryption subkeys unless each is refused by name.
        "--cannot-sign",
        "--cannot-authenticate",
        "--cannot-encrypt",
        "--cipher-suite",
        CIPHER_SUITES[attributes["algorithm"]],
        "--output",
        str(key),
        # Written straight into the public directory: the revocation certificate is never
        # secret and never needs to pass through the vault.
        "--rev-cert",
        str(revocation),
    ]

    for identity in identities:
        generate += ["--userid", identity]

    if attributes.get("expiry") is not None:
        generate += ["--expiration", attributes["expiry"]]

    return [
        tool.invocation(tool_home, *generate),
        # `key delete` is how `sq` 1.4 strips secret material: it removes the secret halves
        # and writes what remains, which is the certificate.
        tool.invocation(
            tool_home,
            "key",
            "delete",
            f"--cert-file={key}",
            f"--output={certificate}",
        ),
    ]


def prospective(home: Home, name: str) -> tuple[Path, Path]:
    """Where the next generation of each half would land, named as it would be named.

    `apply` builds its generation in a `.staging` directory and renames it into place, and
    that suffix is absent here on purpose: staging is cryptid's atomic-commit mechanism
    (ADR-0011), not a step in the procedure. A person following the printed commands writes
    straight to the final directory, because for them there is no half-finished state a
    later invocation could trip over.
    """
    secret = home.prospective("secret", "pgp", name)
    public = home.prospective("public", "pgp", name)
    written = generations.now()

    return (
        secret / f"{written}@{generations.next_number(secret)}",
        public / f"{written}@{generations.next_number(public)}",
    )


def mint_commands(
    home: Home, name: str, attributes: dict[str, Any], identities: list[str]
) -> list[dict[str, Any]]:
    """The mint sequence as `plan` prints it: the real one, plus its scaffolding.

    The two `sq` invocations come from `mint`, unchanged, so they are the words `apply`
    runs. Around them sit the directory creation and the cleanup that cryptid does in
    Python and a person does in the shell — and `sq`'s scratch home is the one thing that
    differs, since `apply`'s is a temporary directory nobody could type.
    """
    secret, public = prospective(home, name)
    generate, strip = mint(
        PRINTED_HOME,
        secret / KEY,
        public / CERT,
        public / REVOCATION,
        attributes,
        identities,
    )

    return [
        {
            "argv": ["mkdir", "-p", str(PRINTED_HOME), str(secret), str(public)],
            "summary": "a scratch home for sq, and the directories the material lands in",
        },
        {
            "argv": generate,
            "summary": "mint the primary and its revocation certificate",
        },
        {"argv": strip, "summary": "strip the secret halves, leaving the certificate"},
        {
            "argv": ["rm", "-rf", str(PRINTED_HOME.parent)],
            "summary": "sq's scratch home holds a copy of the key; it does not survive",
        },
    ]
