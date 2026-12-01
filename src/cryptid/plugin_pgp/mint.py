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


def publish_public(tool_home: Path, candidate: Path, destination: Path) -> list[str]:
    """Validate the private candidate before copying it into the public tree."""
    return [
        "sh",
        "-eu",
        "-c",
        r"""
refuse() { printf '%s\n' "$1" >&2; exit 1; }
{
    IFS= read -r armor || armor=
    [ "$armor" = '-----BEGIN PGP PUBLIC KEY BLOCK-----' ] ||
        refuse 'the extracted certificate is not an armored public key'
    ended=no
    while IFS= read -r line || [ -n "$line" ]; do
        if [ "$ended" = yes ]; then
            [ -z "$line" ] || refuse 'unexpected data after the public key block'
        else
            case "$line" in
                '-----END PGP PUBLIC KEY BLOCK-----') ended=yes ;;
                '-----BEGIN '*|'-----END '*) refuse 'unexpected armor in the public key block' ;;
            esac
        fi
    done
    [ "$ended" = yes ] || refuse 'the public key block has no footer'
} < "$2"
packets=$(sq --home "$1" packet dump "$2")
nl='
'
case "$nl$packets" in
    *"$nl"Secret-Key\ Packet*|*"$nl"Secret-Subkey\ Packet*)
        refuse 'the extracted certificate still carries the secret key' ;;
esac
cat -- "$2" > "$3"
""".strip(),
        "publish-openpgp-certificate",
        str(tool_home),
        str(candidate),
        str(destination),
    ]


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
        generate.append(f"--userid={identity}")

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
    """Mint a subkey, retaining only its secret half in the delivery certificate."""
    complete = tool_home / "subkey-with-primary.pgp"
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
        str(complete),
    ]

    if attributes.get("expiry") is not None:
        add += ["--expiration", attributes["expiry"]]

    # sq writes a complete secret certificate. Never deliver its primary secret.
    # GnuPG's subkey export replaces it with a dummy primary packet. A public
    # primary plus secret subkey is valid too, but oct's TSK reader rejects it.
    # Use an isolated keyring, kill its agent, and remove its secret copies even
    # on failure. Standalone recipes run this same native filtering command.
    # A short symlink avoids Unix socket path limits without putting the keyring
    # outside the caller's private scratch directory.
    isolate = [
        "sh",
        "-eu",
        "-c",
        'mkdir -m 700 -- "$1"; '
        "socket_home=$(mktemp -d /tmp/cryptid-gpg.XXXXXXXXXX); "
        'trap \'gpgconf --homedir "$socket_home/keyring" --kill all; '
        'rm -rf -- "$socket_home" "$1"\' EXIT; '
        'ln -s -- "$1" "$socket_home/keyring"; '
        'gpg --homedir "$socket_home/keyring" --batch --quiet --import "$2"; '
        'gpg --homedir "$socket_home/keyring" --batch --export-secret-subkeys > "$3"; '
        'test -s "$3"; rm -- "$2"',
        "strip-primary-secret",
        str((tool_home / "gnupg").absolute()),
        str(complete),
        str(key),
    ]
    return [
        tool.invocation(tool_home, *add),
        isolate,
        strip_secret(tool_home, key, certificate),
    ]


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

    The tool invocations are the same as in apply, with a predictable scratch path.
    """
    secret, public = prospective(home, name)
    work = secret / "sq-home"
    generate, strip = mint(
        work,
        secret / KEY,
        work / CERT,
        work / "rev-cert.pgp",
        attributes,
        identities,
    )

    return [
        {
            "argv": ["mkdir", "-p", str(secret), str(public)],
            "summary": "the directories the material lands in",
        },
        {
            "argv": ["mkdir", "-m", "700", str(work)],
            "summary": "a fresh sq home inside the vault",
        },
        {
            "argv": generate,
            "summary": "mint the primary",
        },
        {"argv": strip, "summary": "strip the secret halves, leaving the certificate"},
        {
            "argv": publish_public(work, work / CERT, public / CERT),
            "summary": "check the packets before copying to the public directory",
        },
        {
            "argv": ["rm", "-rf", "--", str(work)],
            "summary": "sq's scratch home holds a copy of the key; it does not survive",
        },
    ]


def mint_subkey_commands(
    home: Home, name: str, attributes: dict[str, Any], certified_by: str
) -> list[dict[str, Any]]:
    """The subkey mint and secret-filtering sequence as `plan` prints it."""
    key = primary_key(home, name, certified_by)
    secret, public = prospective(home, name)
    work = secret / "sq-home"
    generate, isolate, strip = mint_subkey(
        work, key, secret / KEY, work / CERT, attributes
    )

    return [
        {
            "argv": ["mkdir", "-p", str(secret), str(public)],
            "summary": "the directories the material lands in",
        },
        {
            "argv": ["mkdir", "-m", "700", str(work)],
            "summary": "a fresh sq home inside the vault",
        },
        {
            "argv": generate,
            "summary": f"mint a {attributes['purpose']} subkey under {certified_by}",
        },
        {"argv": isolate, "summary": "remove the certification primary's secret half"},
        {"argv": strip, "summary": "strip the secret halves, leaving the certificate"},
        {
            "argv": publish_public(work, work / CERT, public / CERT),
            "summary": "check the packets before copying to the public directory",
        },
        {
            "argv": ["rm", "-rf", "--", str(work)],
            "summary": "sq's scratch home holds a copy of the key; it does not survive",
        },
    ]
