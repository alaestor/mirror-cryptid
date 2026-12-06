"""What this plugin will mint, where its artifacts live, the algorithm legible off a
recipient's own prefix, and the toolchain gate in front of generative work."""

from pathlib import Path
from typing import Any

from .. import selftest
from ..home import Home
from .constants import EXPOSURE, KEYGEN_FLAG, PREFIXES, PURPOSE
from .errors import Refused


def check_scope(target: dict[str, Any]) -> dict[str, Any]:
    """Refuse the credentials this segment does not implement, before anything happens."""
    attributes = {**target["attributes"], **target["attributes"].get("config", {})}

    if attributes["purpose"] != PURPOSE:
        raise Refused(
            f"'{target['name']}' is a {attributes['purpose']} credential; this plugin "
            f"implements only {PURPOSE} so far"
        )

    if attributes["policy"]["maxExposure"] != EXPOSURE:
        raise Refused(
            f"'{target['name']}' is {attributes['policy']['maxExposure']}-exposure; this plugin "
            f"mints only {EXPOSURE} credentials in the vault"
        )

    if attributes["algorithm"] not in KEYGEN_FLAG:
        known = ", ".join(sorted(KEYGEN_FLAG))
        raise Refused(
            f"'{target['name']}' records algorithm '{attributes['algorithm']}', which "
            f"this plugin cannot mint; it knows {known}"
        )

    return attributes


def secret_artifact(home: Home, name: str) -> Path:
    return home.artifact("secret", "age", name)


def public_artifact(home: Home, name: str) -> Path:
    return home.artifact("public", "age", name)


def algorithm_of(recipient: str) -> str | None:
    """The algorithm legible from the recipient's own prefix, or `None` if unrecognized."""
    for prefix, algorithm in PREFIXES:
        if recipient.startswith(prefix):
            if algorithm == "x25519" and "1" in recipient[len(prefix) :]:
                return None
            return algorithm

    return None


def gate(work: Path) -> None:
    """Refuse generative work until the toolchain passes its self-test."""
    scratch = work / "selftest"
    scratch.mkdir()

    failed = [
        result
        for result in selftest.run_checks(scratch, only="age.")
        if result.status is selftest.Status.FAIL
    ]

    if failed:
        named = "; ".join(f"{result.name}: {result.detail}" for result in failed)
        raise Refused(f"selftest failed, so nothing was minted: {named}")
