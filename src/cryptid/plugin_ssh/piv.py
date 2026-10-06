"""Import a vault-minted ECDSA SSH signing key into a YubiKey PIV slot."""

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from . import scope, tool
from .constants import PRIVATE
from .errors import Refused

RECIPE = "copy-to-piv"
APPLET = "piv"
YKMAN_TOUCH_POLICY = {"off": "never", "on": "always", "cached": "cached"}


def check(target: dict[str, Any], schema: dict[str, Any]) -> dict[str, str]:
    attributes = target["attributes"]
    credential = schema.get("credentials", {}).get(attributes["credential"])
    config = attributes["config"]
    if credential is None:
        raise Refused(f"'{target['name']}' names undeclared credential")
    if credential["purpose"] != "signing":
        raise Refused(f"'{target['name']}' PIV landing requires a signing credential")
    if credential["policy"]["maxExposure"] != "hardware":
        raise Refused(
            f"'{target['name']}' PIV import requires hardware-exposure policy"
        )
    if credential["config"]["algorithm"] != "ecdsa-p256":
        raise Refused(f"'{target['name']}' PIV import supports only ecdsa-p256")
    if not attributes.get("serial"):
        raise Refused(f"'{target['name']}' declares no device serial")
    if None in (config["slot"], config["pinPolicy"], config["touchPolicy"]):
        raise Refused(
            f"'{target['name']}' PIV landing needs slot, pinPolicy, and touchPolicy"
        )
    return {
        "credential": attributes["credential"],
        "device": attributes["device"],
        "serial": attributes["serial"],
        "slot": config["slot"],
        "pin_policy": config["pinPolicy"],
        "touch_policy": config["touchPolicy"],
    }


def _secret(request: dict[str, Any], device: str, role: str) -> str:
    key = f"pin:{device}.{APPLET}.{role}"
    delivered = request.get("secrets", {})
    if key not in delivered:
        raise Refused(f"{key} was not delivered; apply cannot authenticate to the card")
    with os.fdopen(delivered[key], "rb") as stream:
        return stream.read().decode()


def _command(scoped: dict[str, str], private: Path) -> list[str]:
    return tool.ykman_invocation(
        "--device",
        scoped["serial"],
        "piv",
        "keys",
        "import",
        "--pin-policy",
        scoped["pin_policy"],
        "--touch-policy",
        YKMAN_TOUCH_POLICY[scoped["touch_policy"]],
        scoped["slot"],
        str(private),
    )


def landing_plan(request: dict[str, Any]) -> dict[str, Any]:
    scoped = check(request["target"], request["schema"])
    home = Home(Path(request["home"]["root"]))
    source = generations.current(scope.secret_artifact(home, scoped["credential"]))
    if source is not None:
        return {
            "requires": [
                {"pin": f"{scoped['device']}.piv.management-key"},
                {"pin": f"{scoped['device']}.piv.pin"},
            ],
            "actions": [
                {
                    "kind": "generative",
                    "destructive": True,
                    "summary": f"import SSH CA into PIV slot {scoped['slot']} on {scoped['device']}",
                }
            ],
        }
    return {
        "requires": [
            "vault-unlocked",
            {"pin": f"{scoped['device']}.piv.management-key"},
            {"pin": f"{scoped['device']}.piv.pin"},
        ],
        "actions": [
            {
                "kind": "derived",
                "summary": f"import SSH CA into PIV slot {scoped['slot']} after minting its vault artifact",
            }
        ],
    }


def landing_apply(request: dict[str, Any]) -> dict[str, Any]:
    scoped = check(request["target"], request["schema"])
    home = Home(Path(request["home"]["root"]))
    if not home.vault_is_open:
        raise Refused(
            "the vault is closed; PIV import needs the credential private artifact"
        )
    source = generations.current(scope.secret_artifact(home, scoped["credential"]))
    if source is None or not (source.path / PRIVATE).is_file():
        raise Refused(
            f"'{scoped['credential']}' has no vault private artifact; apply it first"
        )
    # `ssh-keygen` mints OpenSSH private-key format; ykman imports PEM. Convert a
    # disposable copy inside the unlocked vault, never the stored source generation.
    with tempfile.TemporaryDirectory(dir=home.private) as scratch:
        converted = Path(scratch) / PRIVATE
        shutil.copyfile(source.path / PRIVATE, converted)
        converted.chmod(0o600)
        tool.run(
            [
                "ssh-keygen",
                "-p",
                "-q",
                "-m",
                "PEM",
                "-P",
                "",
                "-N",
                "",
                "-f",
                str(converted),
            ]
        )
        tool.run_stdin(
            _command(scoped, converted),
            [
                _secret(request, scoped["device"], "management-key"),
                _secret(request, scoped["device"], "pin"),
            ],
        )
    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "destructive": True,
                "summary": f"imported SSH CA into PIV slot {scoped['slot']} on {scoped['device']}",
            }
        ],
    }


def landing_probe(request: dict[str, Any]) -> dict[str, Any]:
    scoped = check(request["target"], request["schema"])
    return {
        "findings": [
            {
                "level": "warning",
                "name": "ssh-piv-landing-unconfirmed",
                "message": (
                    f"PIV SSH CA import in slot {scoped['slot']} cannot be confirmed "
                    "by this plugin"
                ),
            }
        ]
    }


def landing_proof(request: dict[str, Any]) -> dict[str, Any]:
    check(request["target"], request["schema"])
    return {
        "result": "not-applicable",
        "reason": "PIV key use is delegated to YKCS11 and the SSH agent",
    }
