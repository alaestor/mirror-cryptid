"""What this plugin will mint, where its artifacts live, the algorithm legible off a
public key line, and the toolchain gate in front of generative work."""

from pathlib import Path
from typing import Any

from .. import selftest
from ..home import Home
from .constants import EXPOSURE, KEYGEN_FLAGS, KEY_TYPES, PURPOSE
from .errors import Refused


def check_scope(target: dict[str, Any]) -> dict[str, Any]:
    """Refuse the credentials this segment does not implement, before anything happens.

    `algorithm` is this plugin's own, declared under the credential's `config` block
    (ADR-0037), so it is folded back onto the attributes this function returns — the rest
    of this plugin reads it by name and has no reason to know it arrived nested.

    `hardware`-exposure is a credential this module never mints itself (`landing.py`'s
    `generate-on-card` does, onto the FIDO2 applet, per plan/09-hardware-credentials/05) --
    it is accepted here the same way `plugin_pgp.scope.check_scope` accepts its own
    hardware exposure, so `verbs.plan`/`apply` can report "nothing to mint here" rather
    than refusing a credential a landing already handles.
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

    if attributes["algorithm"] not in KEYGEN_FLAGS:
        known = ", ".join(sorted(KEYGEN_FLAGS))
        raise Refused(
            f"'{target['name']}' records algorithm '{attributes['algorithm']}', which "
            f"this plugin cannot mint; it knows {known}"
        )

    return attributes


def secret_artifact(home: Home, name: str) -> Path:
    return home.artifact("secret", "ssh", name)


def public_artifact(home: Home, name: str) -> Path:
    return home.artifact("public", "ssh", name)


def fields(line: str) -> tuple[str, str, str] | None:
    """A public key line split into its three fields, or `None` if it is not one.

    A line is `<type> <base64 blob> [comment]`, whitespace-separated, and only the first
    two fields mean anything to OpenSSH (research cluster 1). An options prefix would make
    this wrong, and that is deliberate: options are a property of a *grant of access*, not
    of a key, so a line carrying them is not something this plugin ever produces.
    """
    parts = line.strip().split(maxsplit=2)

    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        return None

    return parts[0], parts[1], parts[2] if len(parts) == 3 else ""


def algorithm_of(line: str) -> str | None:
    """The algorithm legible from the public line's own first field, or `None`."""
    split = fields(line)

    return KEY_TYPES[split[0]] if split is not None else None


def gate(work: Path) -> None:
    """ADR-0018's gate: generative work does not proceed on an unproven toolchain.

    Only the `ssh.` checks: `ssh-keygen` is the whole of this plugin's toolchain, and a
    YubiKey's absence has nothing to say about minting a software keypair.
    """
    scratch = work / "selftest"
    scratch.mkdir()

    failed = [
        result
        for result in selftest.run_checks(scratch, only="ssh.")
        if result.status is selftest.Status.FAIL
    ]

    if failed:
        named = "; ".join(f"{result.name}: {result.detail}" for result in failed)
        raise Refused(f"selftest failed, so nothing was minted: {named}")
