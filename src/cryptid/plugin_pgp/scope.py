"""What this plugin will mint, where its artifacts live, and the toolchain gate in front
of generative work."""

from pathlib import Path
from typing import Any

from .. import selftest
from ..home import Home
from . import tool
from .constants import CIPHER_SUITES, EXPOSURE, FIELDS, PURPOSE, SUBKEY_PURPOSES, USERID
from .errors import Refused


def check_scope(target: dict[str, Any]) -> dict[str, Any]:
    """Refuse the credentials this segment does not implement, before anything happens.

    `algorithm` and `expiry` are this plugin's own, declared under the credential's
    `config` block (ADR-0037) rather than at its root, so they are folded back onto the
    attributes this function returns — the rest of this plugin reads them by name and has
    no reason to know they arrived nested.

    ADR-0070 widens this from a single shape to two: a certification primary (`offline`,
    minted here, or `hardware`, minted only through a landing — this module's `plan`/
    `apply` have nothing to do for one of those, and say so rather than reaching for `sq`),
    and a sign/encrypt/authenticate subkey, which this module mints for either of two
    exposures that both leave the vault to be minted at all — `offline`, staying there, or
    `host-resident`, which plan/12-sealing-host-material's `age-encrypt` mechanism later
    seals for delivery elsewhere — and never mints for the third, `hardware`, which is
    `landing.py`'s to land instead.
    """
    attributes = {**target["attributes"], **target["attributes"].get("config", {})}
    purpose = attributes["purpose"]

    if purpose == PURPOSE:
        if attributes["exposure"] not in (EXPOSURE, "hardware"):
            raise Refused(
                f"'{target['name']}' is {attributes['exposure']}-exposure; a "
                f"{PURPOSE} primary is either {EXPOSURE} or hardware"
            )

        if not attributes["userids"]:
            raise Refused(f"'{target['name']}' declares no user IDs to mint under")
    elif purpose in SUBKEY_PURPOSES:
        if attributes["exposure"] not in (EXPOSURE, "hardware", "host-resident"):
            raise Refused(
                f"'{target['name']}' is {attributes['exposure']}-exposure; a "
                f"{purpose} subkey is {EXPOSURE}, hardware, or host-resident"
            )

        if not attributes.get("certifiedBy"):
            raise Refused(
                f"'{target['name']}' names no certifiedBy primary to mint this "
                f"{purpose} subkey under"
            )
    else:
        raise Refused(
            f"'{target['name']}' is a {purpose} credential; this plugin implements "
            f"only {PURPOSE} and {', '.join(SUBKEY_PURPOSES)}"
        )

    if attributes["algorithm"] not in CIPHER_SUITES:
        known = ", ".join(sorted(CIPHER_SUITES))
        raise Refused(
            f"'{target['name']}' records algorithm '{attributes['algorithm']}', which this "
            f"plugin cannot mint; it knows {known}"
        )

    return attributes


def secret_artifact(home: Home, name: str) -> Path:
    return home.artifact("secret", "pgp", name)


def public_artifact(home: Home, name: str) -> Path:
    return home.artifact("public", "pgp", name)


def inspect(work: Path, material: Path) -> dict[str, Any]:
    """What `sq` says about one file, as fields rather than prose."""
    prose = tool.sq(work, "inspect", str(material))

    observed: dict[str, Any] = {
        field: (match.group(1) if (match := pattern.search(prose)) else None)
        for field, pattern in FIELDS.items()
    }
    observed["userids"] = USERID.findall(prose)

    return observed


def gate(work: Path) -> None:
    """ADR-0018's gate: generative work does not proceed on an unproven toolchain.

    Only the `sq` checks, because `sq` is the whole of this plugin's toolchain and a
    YubiKey's absence has nothing to say about minting an offline key.
    """
    # `selftest` builds its own tool home under whatever directory it is given, so it gets
    # one of its own: sharing would collide with this plugin's.
    scratch = work / "selftest"
    scratch.mkdir()

    failed = [
        result
        for result in selftest.run_checks(scratch, only="sq.")
        if result.status is selftest.Status.FAIL
    ]

    if failed:
        named = "; ".join(f"{result.name}: {result.detail}" for result in failed)
        raise Refused(f"selftest failed, so nothing was minted: {named}")
