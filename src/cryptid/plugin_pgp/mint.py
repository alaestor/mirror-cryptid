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
    """The `sq` invocations that mint a certify-only primary. Written once, here.

    `apply` runs these and `plan` prints them, from this one function, because two
    spellings of the same sequence is exactly the drift ADR-0004 is about. There is no
    branch in it: the same state produces the same words every time, which is what makes
    the printed sequence a promise rather than an illustration (ADR-0003).

    `rev_cert` is a throwaway: the pinned `sq` (unlike the newer one this plugin was first
    designed against) makes `--rev-cert` mandatory on `key generate`, so this mint still
    produces *an* emergency certificate, but into scratch space the caller discards with
    the rest of `tool_home`'s temp directory. ADR-0080 still holds -- the certificate an
    operator actually gets comes from `pgp-revoke`'s own `mechanism.py`, generated on
    demand from the vault-resident secret key via `sq key revoke`, never from this one.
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
    """The `sq` invocations that mint an `offline` sign/encrypt/authenticate subkey under
    an already-vault-resident certification primary (`config.certifiedBy`, ADR-0070).

    Same written-once idiom as `mint`: `apply` runs these and `plan` prints them, from this
    one function, so there is no branch that could say two different things. Unlike `mint`,
    there is no fresh `--rev-cert` — a subkey is revoked by revoking or expiring itself
    (`sq key subkey delete`/`--expiration`), never by the primary's own revocation
    certificate, so minting one creates nothing new to keep secret about the primary.
    """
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
    """The subkey mint sequence as `plan` prints it, mirroring `mint_commands` — the two
    `sq` invocations come from `mint_subkey`, unchanged, so `apply` runs the exact words
    `plan` showed.

    Reads `certifiedBy`'s current secret key rather than taking it as an argument, the same
    way `apply` will: `plan` says once, in its own voice, what it assumed with the vault
    open (docs/plugins.md#what-plan-may-say) — and unlike a primary's mint, a subkey's needs
    material that has to already exist, so this is where that assumption is made and named.
    """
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
