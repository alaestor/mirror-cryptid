"""What this plugin will mint, where its artifacts live, and the toolchain gate in front
of generative work."""

from pathlib import Path
from typing import Any

from .. import selftest
from ..home import Home
from . import tool
from .constants import CIPHER_SUITES, EXPOSURE, FIELDS, PURPOSE, USERID
from .errors import Refused


def check_scope(target: dict[str, Any]) -> dict[str, Any]:
    """Refuse the credentials this segment does not implement, before anything happens.

    `algorithm` and `expiry` are this plugin's own, declared under the credential's
    `config` block (ADR-0037) rather than at its root, so they are folded back onto the
    attributes this function returns — the rest of this plugin reads them by name and has
    no reason to know they arrived nested.
    """
    attributes = {**target["attributes"], **target["attributes"].get("config", {})}

    if attributes["purpose"] != PURPOSE:
        raise Refused(
            f"'{target['name']}' is a {attributes['purpose']} credential; this plugin "
            f"implements only the {PURPOSE} primary so far"
        )

    if attributes["exposure"] != EXPOSURE:
        raise Refused(
            f"'{target['name']}' is {attributes['exposure']}-exposure; card subkeys and "
            "host material need hardware and are not built yet"
        )

    if attributes["algorithm"] not in CIPHER_SUITES:
        known = ", ".join(sorted(CIPHER_SUITES))
        raise Refused(
            f"'{target['name']}' records algorithm '{attributes['algorithm']}', which this "
            f"plugin cannot mint; it knows {known}"
        )

    if not attributes["userids"]:
        raise Refused(f"'{target['name']}' declares no user IDs to mint under")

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
