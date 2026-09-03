"""What this plugin will mint, where its artifacts live, the algorithm legible off a
recipient's own prefix, and the toolchain gate in front of generative work."""

from pathlib import Path
from typing import Any

from .. import selftest
from ..home import Home
from .constants import EXPOSURE, KEYGEN_FLAG, PREFIXES, PURPOSE
from .errors import Refused


def check_scope(target: dict[str, Any]) -> dict[str, Any]:
    """Refuse the credentials this segment does not implement, before anything happens.

    `algorithm` is this plugin's own, declared under the credential's `config` block
    (ADR-0037) rather than at its root, so it is folded back onto the attributes this
    function returns — the rest of this plugin reads it by name and has no reason to know
    it arrived nested.

    `hardware`-exposure is a credential this module never mints itself (`landing.py`'s
    `generate-on-card` does, onto the PIV applet, via `age-plugin-yubikey`) -- it is
    accepted here the same way `plugin_pgp.scope.check_scope`/`plugin_ssh.scope.check_scope`
    accept their own hardware exposure, so `verbs.plan`/`apply` can report "nothing to
    mint here" rather than refusing a credential a landing already handles.
    """
    attributes = {**target["attributes"], **target["attributes"].get("config", {})}

    if attributes["purpose"] != PURPOSE:
        raise Refused(
            f"'{target['name']}' is a {attributes['purpose']} credential; this plugin "
            f"implements only {PURPOSE} so far"
        )

    if attributes["exposure"] not in (EXPOSURE, "hardware"):
        raise Refused(
            f"'{target['name']}' is {attributes['exposure']}-exposure; this plugin "
            f"implements only {EXPOSURE} (minted here) or hardware (minted by a landing)"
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
            return algorithm

    return None


def gate(work: Path) -> None:
    """ADR-0018's gate: generative work does not proceed on an unproven toolchain.

    Only the `age.` checks, because `age` and `age-keygen` are the whole of this plugin's
    toolchain and a YubiKey's absence has nothing to say about minting a software keypair.
    """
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
