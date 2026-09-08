"""Minting a certify-only primary: the `sq` invocations, where the next generation lands,
and the sequence `plan` prints around both."""

from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from . import tool
from .constants import (
    CERT,
    CIPHER_SUITES,
    KEY,
    PRINTED_HOME,
    SUBKEY_CAPABILITY,
)
from .errors import Refused


def strip_secret(tool_home: Path, key: Path, certificate: Path) -> list[str]:
    """`key delete` -- how `sq` 1.4 strips secret material: it removes the secret halves
    of whatever `--cert-file` names and writes what remains, which is the certificate.
    Depends only on a key already on disk, primary or subkey alike, so this is also the
    whole of what a split-artifact `apply` reruns to recover a public half that never
    committed, without minting anything new (T17/`generations.orphaned`)."""
    return tool.invocation(
        tool_home,
        "key",
        "delete",
        f"--cert-file={key}",
        f"--output={certificate}",
    )


def mint(
    tool_home: Path,
    key: Path,
    certificate: Path,
    rev_cert: Path,
    attributes: dict[str, Any],
    identities: list[str],
) -> list[list[str]]:
    """The `sq` invocations that mint a certify-only primary. Written once, here."""
    generate = [
        "key",
        "generate",
        "--own-key",
        "--without-password",
        # A certify-only primary: no subkeys at all. `sq` adds signing, authentication,
        "--cannot-sign",
        "--cannot-authenticate",
        "--cannot-encrypt",
        "--cipher-suite",
        CIPHER_SUITES[attributes["algorithm"]],
        "--output",
        str(key),
        "--rev-cert",
        str(rev_cert),
    ]

    for identity in identities:
        generate += ["--userid", identity]

    if attributes.get("expiry") is not None:
        generate += ["--expiration", attributes["expiry"]]

    return [
        tool.invocation(tool_home, *generate),
        strip_secret(tool_home, key, certificate),
    ]


def mint_subkey(
    tool_home: Path,
    primary_key: Path,
    key: Path,
    certificate: Path,
    attributes: dict[str, Any],
) -> list[list[str]]:
    """The `sq` invocations that mint an `offline` sign/encrypt/authenticate subkey under."""
    add = [
        "key",
        "subkey",
        "add",
        f"--cert-file={primary_key}",
        "--without-password",
        *SUBKEY_CAPABILITY[attributes["purpose"]],
        "--cipher-suite",
        CIPHER_SUITES[attributes["algorithm"]],
        "--output",
        str(key),
    ]

    if attributes.get("expiry") is not None:
        add += ["--expiration", attributes["expiry"]]

    return [tool.invocation(tool_home, *add), strip_secret(tool_home, key, certificate)]


def primary_key(home: Home, name: str, certified_by: str) -> Path:
    """Where `certifiedBy`'s current secret key lives, vault-resident and already minted
    — the one thing a subkey mint needs that a primary mint does not. `Refused` rather than
    a missing-file error from `sq`, because "the primary has never been minted" is this
    plugin's own fact to report, not a shell error a person has to translate."""
    current = generations.current(home.artifact("secret", "pgp", certified_by))

    if current is None:
        raise Refused(
            f"'{name}' names certifiedBy '{certified_by}', which has not been minted yet"
        )

    return current.path / KEY


def prospective(home: Home, name: str) -> tuple[Path, Path]:
    """Where the next generation of each half would land, named as it would be named."""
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
        PRINTED_HOME / "rev-cert.pgp",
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
            "summary": "mint the primary",
        },
        {"argv": strip, "summary": "strip the secret halves, leaving the certificate"},
        {
            "argv": ["rm", "-rf", str(PRINTED_HOME.parent)],
            "summary": "sq's scratch home holds a copy of the key; it does not survive",
        },
    ]


def mint_subkey_commands(
    home: Home, name: str, attributes: dict[str, Any], certified_by: str
) -> list[dict[str, Any]]:
    """The subkey mint sequence as `plan` prints it, mirroring `mint_commands` — the two."""
    key = primary_key(home, name, certified_by)
    secret, public = prospective(home, name)
    generate, strip = mint_subkey(
        PRINTED_HOME, key, secret / KEY, public / CERT, attributes
    )

    return [
        {
            "argv": ["mkdir", "-p", str(PRINTED_HOME), str(secret), str(public)],
            "summary": "a scratch home for sq, and the directories the material lands in",
        },
        {
            "argv": generate,
            "summary": f"mint a {attributes['purpose']} subkey under {certified_by}",
        },
        {"argv": strip, "summary": "strip the secret halves, leaving the certificate"},
        {
            "argv": ["rm", "-rf", str(PRINTED_HOME.parent)],
            "summary": "sq's scratch home holds a copy of the key; it does not survive",
        },
    ]
