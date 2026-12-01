"""Import a vault-minted ECDSA SSH signing key into a YubiKey PIV slot."""

import json
import os
import secrets
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .. import generations
from ..cards import decimal_serial
from ..home import Home
from ..manual import Step, generation_listing
from . import scope, tool
from .constants import LANDING_RECORD, PRIVATE, PUBLIC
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


def _record(
    home: Home, name: str
) -> tuple[generations.Generation | None, dict[str, str] | None]:
    current = generations.current(scope.public_artifact(home, name))
    if current is None or not (current.path / LANDING_RECORD).is_file():
        return current, None
    return current, json.loads((current.path / LANDING_RECORD).read_text())


def _source_line(home: Home, credential: str) -> str | None:
    source = generations.current(scope.public_artifact(home, credential))
    if source is None or not (source.path / PUBLIC).is_file():
        return None
    return (source.path / PUBLIC).read_text().strip()


def _matches(
    record: dict[str, str] | None, scoped: dict[str, str], line: str | None
) -> bool:
    return bool(
        record
        and line
        and record.get("line") == line
        and all(
            record.get(key) == scoped[key]
            for key in ("serial", "slot", "pin_policy", "touch_policy")
        )
    )


def _already_imported(
    request: dict[str, Any], home: Home, scoped: dict[str, str], line: str | None
) -> bool:
    name = request["target"]["name"]
    _, record = _record(home, name)
    if record is None or f"{scoped['device']}.{APPLET}" in request.get(
        "prior_destructive", []
    ):
        return False
    if not _matches(record, scoped, line):
        raise Refused(
            f"'{name}' differs from the recorded PIV source or slot policy. "
            "Investigate the existing import before replacing it"
        )
    return True


def _proof_requirements(scoped: dict[str, str]) -> list[Any]:
    device = scoped["device"]
    needs: list[Any] = [
        "vault-unlocked",
        {"card-present": device},
        {"pin": f"{device}.{APPLET}.pin"},
    ]
    if scoped["touch_policy"] != "off":
        needs.append({"touch": 1})
    return needs


def _challenge(scoped: dict[str, str], pin: str, line: str) -> tuple[bool, str]:
    """Sign with exactly the declared token and compare against the expected public key."""
    # Other plugin packages carry this module but never use PIV. Import the driver only
    # for an SSH PIV proof, so those packages need no unrelated hardware dependency.
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key
    from ykman.device import list_all_devices
    from yubikit.core import InvalidPinError, NotSupportedError
    from yubikit.core.smartcard import ApduError, SmartCardConnection
    from yubikit.piv import KEY_TYPE, PivSession, SLOT

    try:
        public = load_ssh_public_key(line.encode())
    except ValueError:
        return False, "the recorded SSH public key cannot be parsed"
    if (
        not isinstance(public, ec.EllipticCurvePublicKey)
        or public.curve.name != "secp256r1"
    ):
        return False, "the recorded public key is not ECDSA P-256"

    serial = decimal_serial(scoped["serial"])
    matches = [
        device
        for device, info in list_all_devices((SmartCardConnection,))
        if serial is not None and decimal_serial(info.serial) == serial
    ]
    if len(matches) != 1:
        return (
            False,
            f"expected one connected YubiKey with serial {scoped['serial']}; found {len(matches)}",
        )

    try:
        with matches[0].open_connection(SmartCardConnection) as connection:
            session = PivSession(connection)
            session.verify_pin(pin)
            challenge = secrets.token_bytes(32)
            signature = session.sign(
                SLOT(int(scoped["slot"], 16)),
                KEY_TYPE.ECCP256,
                challenge,
                hashes.SHA256(),
            )
            public.verify(signature, challenge, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False, "the PIV slot signed with a different key"
    except (
        ApduError,
        InvalidPinError,
        NotSupportedError,
        OSError,
        ValueError,
    ) as error:
        return False, f"PIV signature check failed: {error}"

    return (
        True,
        f"PIV slot {scoped['slot']} on serial {scoped['serial']} signed a challenge",
    )


def landing_plan(request: dict[str, Any]) -> dict[str, Any]:
    scoped = check(request["target"], request["schema"])
    home = Home(Path(request["home"]["root"]))
    if _already_imported(
        request, home, scoped, _source_line(home, scoped["credential"])
    ):
        return {"requires": [], "actions": []}
    if not home.vault_is_open:
        return {"requires": ["vault-unlocked"], "actions": []}

    source = generations.current(
        home.prospective("secret", "ssh", scoped["credential"])
    )
    summary = f"import SSH CA into PIV slot {scoped['slot']} on {scoped['device']}"
    if source is None:
        summary += " after minting its vault artifact"
    return {
        "requires": [
            *_proof_requirements(scoped),
            {"pin": f"{scoped['device']}.{APPLET}.management-key"},
        ],
        "actions": [
            {
                "kind": "generative",
                "destructive": True,
                "summary": summary,
            }
        ],
    }


def landing_apply(request: dict[str, Any]) -> dict[str, Any]:
    scoped = check(request["target"], request["schema"])
    home = Home(Path(request["home"]["root"]))
    line = _source_line(home, scoped["credential"])
    if _already_imported(request, home, scoped, line):
        return {"requires": [], "actions": []}
    if not home.vault_is_open:
        raise Refused(
            "the vault is closed; PIV import needs the credential private artifact"
        )
    source = generations.current(scope.secret_artifact(home, scoped["credential"]))
    if source is None or not (source.path / PRIVATE).is_file():
        raise Refused(
            f"'{scoped['credential']}' has no vault private artifact; apply it first"
        )
    if line is None:
        raise Refused(f"'{scoped['credential']}' has no public SSH key; apply it first")
    management_key = _secret(request, scoped["device"], "management-key")
    pin = _secret(request, scoped["device"], "pin")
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
            [management_key, pin],
        )

    proved, reason = _challenge(scoped, pin, line)
    if not proved:
        raise Refused(f"PIV import completed but proof failed: {reason}")

    record = {**scoped, "line": line}
    with generations.stage(
        scope.public_artifact(home, request["target"]["name"])
    ) as staged:
        (staged.path / LANDING_RECORD).write_text(json.dumps(record))
        current = staged.commit()
    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "destructive": True,
                "summary": f"imported SSH CA into PIV slot {scoped['slot']} on {scoped['device']} as {current.name}",
            }
        ],
        "observed": {"generation": current.name, "line": line},
    }


def landing_probe(request: dict[str, Any]) -> dict[str, Any]:
    scoped = check(request["target"], request["schema"])
    home = Home(Path(request["home"]["root"]))
    current, recorded = _record(home, request["target"]["name"])
    if recorded is None:
        return {
            "requires": [],
            "actions": [],
            "observed": {"generation": current.name if current else None},
            "facts": {"exists": False},
            "findings": [
                {
                    "level": "ok",
                    "name": "ssh-piv-landing-nothing-recorded",
                    "message": "nothing has been imported here yet",
                }
            ],
        }

    findings = []
    if not _matches(recorded, scoped, _source_line(home, scoped["credential"])):
        findings.append(
            {
                "level": "problem",
                "name": "ssh-piv-landing-drift",
                "message": "the recorded PIV import no longer matches the source key or declared slot policy",
            }
        )
    findings.append(
        {
            "level": "warning",
            "name": "ssh-piv-landing-unconfirmed",
            "message": f"{current.name} records PIV slot {scoped['slot']} on serial {scoped['serial']}, but only proof can confirm it still signs",
        }
    )
    return {
        "requires": [],
        "actions": [],
        "observed": {"generation": current.name, "line": recorded.get("line")},
        "facts": {"exists": None},
        "findings": findings,
    }


def landing_proof(request: dict[str, Any]) -> dict[str, Any]:
    scoped = check(request["target"], request["schema"])
    home = Home(Path(request["home"]["root"]))
    _, recorded = _record(home, request["target"]["name"])
    if recorded is None:
        return {
            "result": "failed",
            "reason": "the PIV import has no recorded generation",
        }
    if not _matches(recorded, scoped, _source_line(home, scoped["credential"])):
        return {
            "result": "failed",
            "reason": "the PIV import record differs from its source key or declared slot policy",
        }

    pin = _secret(request, scoped["device"], "pin")
    proved, reason = _challenge(scoped, pin, recorded["line"])
    return {"result": "proved" if proved else "failed", "reason": reason}


def landing_proof_plan(request: dict[str, Any]) -> dict[str, Any]:
    scoped = check(request["target"], request["schema"])
    home = Home(Path(request["home"]["root"]))
    _, recorded = _record(home, request["target"]["name"])
    if _matches(recorded, scoped, _source_line(home, scoped["credential"])):
        return {"requires": _proof_requirements(scoped)}
    return {"requires": []}


def landing_recover(request: dict[str, Any]) -> dict[str, Any]:
    scoped = check(request["target"], request["schema"])
    home = Home(Path(request["home"]["root"]))
    name = request["target"]["name"]
    source_box = home.prospective("secret", "ssh", scoped["credential"])
    public_box = home.prospective("public", "ssh", scoped["credential"])
    source = generations.current(source_box) if home.vault_is_open else None
    public = generations.current(public_box)
    if source is None or public is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: no vault source is available",
                    body=(
                        "This PIV landing is a copy of a vault-minted SSH key. Open the "
                        "vault and locate its source credential before attempting to "
                        "restore the card. The card's private key cannot be exported."
                    ),
                ).emit()
            ]
        }

    return {
        "steps": [
            Step(
                title=f"{name}: restore the PIV copy",
                body=(
                    f"The vault source is `{source.path / PRIVATE}`; its public line is "
                    f"`{public.path / PUBLIC}`. Check serial {scoped['serial']} and "
                    f"slot {scoped['slot']} before continuing. Import replaces any key "
                    "already in that slot. Make a disposable copy of the private key "
                    "inside the open vault, convert that copy with `ssh-keygen -p -m PEM "
                    "-P '' -N '' -f COPY`, and import it with `ykman --device "
                    f"{scoped['serial']} piv keys import --pin-policy "
                    f"{scoped['pin_policy']} --touch-policy "
                    f"{YKMAN_TOUCH_POLICY[scoped['touch_policy']]} {scoped['slot']} "
                    "COPY`. Supply the PIV management key when prompted. Delete COPY "
                    "before closing the vault. Then make the token sign a challenge "
                    "and verify it against the public line; a successful import "
                    "command alone does not prove the right key is in the slot."
                ),
                commands=(
                    generation_listing(source_box, "private key generations"),
                    generation_listing(public_box, "public key generations"),
                ),
            ).emit()
        ]
    }
