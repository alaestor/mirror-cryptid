"""Import a vault-minted ECDSA SSH signing key into a YubiKey PIV slot."""

import json
import os
import secrets
from pathlib import Path
from typing import Any

from .. import _plugin_io, artifact, generations, interaction
from ..cards import decimal_serial
from ..home import Home
from ..manual import Step, generation_listing
from . import scope, tool
from .constants import (
    COPY_TO_PIV,
    HARDWARE,
    LANDING_RECORD,
    PIV_APPLET,
    PRIVATE,
    PUBLIC,
)
from .errors import Refused

RECIPE = COPY_TO_PIV
APPLET = PIV_APPLET


def check(target: dict[str, Any], schema: dict[str, Any]) -> dict[str, str]:
    attributes = target["attributes"]
    credential = schema.get("credentials", {}).get(attributes["credential"])
    config = attributes["config"]
    if credential is None:
        raise Refused(f"'{target['name']}' names undeclared credential")
    if credential["purpose"] != "signing":
        raise Refused(f"'{target['name']}' PIV landing requires a signing credential")
    if credential["policy"]["maxExposure"] != HARDWARE:
        raise Refused(
            f"'{target['name']}' PIV import requires hardware-exposure policy"
        )
    if credential["config"]["algorithm"] != "ecdsa-p256":
        raise Refused(f"'{target['name']}' PIV import supports only ecdsa-p256")
    serial = decimal_serial(attributes.get("serial"))
    if serial is None:
        raise Refused(f"'{target['name']}' declares no valid decimal device serial")
    if None in (config["slot"], config["pinPolicy"], config["touchPolicy"]):
        raise Refused(
            f"'{target['name']}' PIV landing needs slot, pinPolicy, and touchPolicy"
        )
    return {
        "credential": attributes["credential"],
        "device": attributes["device"],
        "serial": serial,
        "slot": config["slot"],
        "pin_policy": config["pinPolicy"],
        "touch_policy": config["touchPolicy"],
    }


def _close_unused_secrets(request: dict[str, Any], consumed: set[str]) -> None:
    for key, fd in list(request.get("secrets", {}).items()):
        if key not in consumed and isinstance(fd, int) and not isinstance(fd, bool):
            try:
                os.close(fd)
            except OSError:
                pass


def _secret(request: dict[str, Any], device: str, role: str) -> str:
    key = f"pin:{device}.{APPLET}.{role}"
    return _plugin_io.read_request_secret(request, key, Refused)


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
        scoped["touch_policy"],
        scoped["slot"],
        str(private),
    )


def _record(
    home: Home, name: str
) -> tuple[generations.Generation | None, dict[str, Any] | None]:
    current = generations.current(scope.public_artifact(home, name))
    if current is None:
        return None, None
    record = _plugin_io.read_json_record(
        current.path / LANDING_RECORD,
        Refused,
        label=f"PIV landing record in {current.name}",
        optional=True,
    )
    return current, record


def _source_line(home: Home, credential: str) -> str | None:
    current = generations.current(scope.public_artifact(home, credential))
    if current is None or not (current.path / PUBLIC).is_file():
        return None
    return (current.path / PUBLIC).read_text().strip()


def _matches(
    record: dict[str, Any] | None, scoped: dict[str, str], line: str | None
) -> bool:
    if not record or not line or record.get("line") != line:
        return False
    if decimal_serial(record.get("serial")) != scoped["serial"]:
        return False
    return all(
        record.get(key) == scoped[key] for key in ("slot", "pin_policy", "touch_policy")
    )


def _already_imported(
    request: dict[str, Any], home: Home, scoped: dict[str, str], line: str | None
) -> bool:
    if artifact.promised_side(
        request.get("promised", []), scoped["credential"], "public"
    ):
        return False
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
    ]
    if scoped["pin_policy"] != "never":
        needs.append({"pin": f"{device}.{APPLET}.pin"})
    if scoped["touch_policy"] != "never":
        needs.append({"touch": 1})
    return needs


def _connect_device(serial: str):
    from ykman.device import list_all_devices
    from yubikit.core.smartcard import SmartCardConnection

    matches = [
        device
        for device, info in list_all_devices((SmartCardConnection,))
        if decimal_serial(info.serial) == serial
    ]
    if len(matches) != 1:
        raise Refused(
            f"expected one connected YubiKey with serial {serial}; found {len(matches)}"
        )
    return matches[0]


def _import_key(
    scoped: dict[str, str], management_key: str, private_path: Path
) -> None:
    """Import an OpenSSH ECDSA P-256 private key directly via `yubikit.piv.PivSession`."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_ssh_private_key
    from yubikit.core import CommandError, InvalidPinError, NotSupportedError
    from yubikit.core.smartcard import ApduError, SmartCardConnection
    from yubikit.piv import PIN_POLICY, PivSession, SLOT, TOUCH_POLICY

    try:
        key_bytes = bytes.fromhex(management_key)
    except ValueError as error:
        raise Refused(f"invalid PIV management key hex: {error}") from error

    try:
        private_key = load_ssh_private_key(private_path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as error:
        raise Refused(
            f"could not load SSH private key for PIV import: {error}"
        ) from error

    if (
        not isinstance(private_key, ec.EllipticCurvePrivateKey)
        or private_key.curve.name != "secp256r1"
    ):
        raise Refused("PIV import requires an ECDSA P-256 private key")

    try:
        device = _connect_device(scoped["serial"])
        with device.open_connection(SmartCardConnection) as connection:
            session = PivSession(connection)
            session.authenticate(key_bytes)
            session.put_key(
                SLOT(int(scoped["slot"], 16)),
                private_key,
                PIN_POLICY[scoped["pin_policy"].upper()],
                TOUCH_POLICY[scoped["touch_policy"].upper()],
            )
    except Refused:
        raise
    except (
        ApduError,
        CommandError,
        InvalidPinError,
        NotSupportedError,
        OSError,
        ValueError,
        RuntimeError,
    ) as error:
        raise Refused(f"PIV key import failed: {error}") from error


def _challenge(
    scoped: dict[str, str],
    pin: str | None,
    line: str,
    *,
    request: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Sign with exactly the declared token and compare against the expected public key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key
    from yubikit.core import CommandError, InvalidPinError, NotSupportedError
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

    try:
        device = _connect_device(scoped["serial"])
        with device.open_connection(SmartCardConnection) as connection:
            session = PivSession(connection)
            if scoped["pin_policy"] != "never":
                if not pin:
                    return False, "PIV PIN is required for this slot policy"
                session.verify_pin(pin)
            challenge = secrets.token_bytes(32)
            if request is not None:
                interaction.touch(
                    request,
                    phase=f"PIV signing proof (slot {scoped['slot']})",
                    serial=scoped["serial"],
                    applet=APPLET,
                    pin_domain=(
                        "PIV PIN (supplied, not FIDO)"
                        if scoped["pin_policy"] != "never"
                        else "none (pinPolicy=never)"
                    ),
                    policy=scoped["touch_policy"],
                )
            signature = session.sign(
                SLOT(int(scoped["slot"], 16)),
                KEY_TYPE.ECCP256,
                challenge,
                hashes.SHA256(),
            )
            public.verify(signature, challenge, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False, "the PIV slot signed with a different key"
    except Refused as error:
        return False, str(error)
    except (
        ApduError,
        CommandError,
        InvalidPinError,
        NotSupportedError,
        OSError,
        ValueError,
        RuntimeError,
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
        raise Refused(
            "the vault is closed; open it to inspect the source key and plan this destructive PIV import"
        )

    source = generations.current(
        home.prospective("secret", "ssh", scoped["credential"])
    )
    summary = (
        f"import SSH signing key into PIV slot {scoped['slot']} on {scoped['device']}"
    )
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
    consumed: set[str] = set()
    try:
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
            raise Refused(
                f"'{scoped['credential']}' has no public SSH key; apply it first"
            )
        mgmt_key = f"pin:{scoped['device']}.{APPLET}.management-key"
        management_key = _secret(request, scoped["device"], "management-key")
        consumed.add(mgmt_key)
        pin: str | None = None
        if scoped["pin_policy"] != "never":
            pin_key = f"pin:{scoped['device']}.{APPLET}.pin"
            pin = _secret(request, scoped["device"], "pin")
            consumed.add(pin_key)

        _import_key(scoped, management_key, source.path / PRIVATE)

        proved, reason = _challenge(scoped, pin, line, request=request)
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
                    "summary": (
                        f"imported SSH signing key into PIV slot {scoped['slot']} "
                        f"on {scoped['device']} as {current.name}"
                    ),
                }
            ],
            "observed": {"generation": current.name, "line": line},
        }
    finally:
        _close_unused_secrets(request, consumed)


def landing_probe(request: dict[str, Any]) -> dict[str, Any]:
    scoped = check(request["target"], request["schema"])
    home = Home(Path(request["home"]["root"]))
    current, recorded = _record(home, request["target"]["name"])
    if recorded is None:
        if current is not None:
            return {
                "requires": [],
                "actions": [],
                "observed": {"generation": current.name},
                "facts": {"exists": False},
                "findings": [
                    {
                        "level": "problem",
                        "name": "ssh-piv-landing-drift",
                        "message": f"{current.name} is missing {LANDING_RECORD}",
                    }
                ],
            }
        return {
            "requires": [],
            "actions": [],
            "observed": {"generation": None},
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
    consumed: set[str] = set()
    try:
        try:
            scoped = check(request["target"], request["schema"])
            home = Home(Path(request["home"]["root"]))
            _, recorded = _record(home, request["target"]["name"])
        except Refused as error:
            return {"result": "failed", "reason": str(error)}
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

        pin: str | None = None
        if scoped["pin_policy"] != "never":
            pin_key = f"pin:{scoped['device']}.{APPLET}.pin"
            pin = _secret(request, scoped["device"], "pin")
            consumed.add(pin_key)
        proved, reason = _challenge(scoped, pin, recorded["line"], request=request)
        return {"result": "proved" if proved else "failed", "reason": reason}
    finally:
        _close_unused_secrets(request, consumed)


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

    if home.vault_is_open and (source is None or public is None):
        return {
            "steps": [
                Step(
                    title=f"{name}: no vault source is available",
                    body=(
                        "This PIV landing is a copy of a vault-minted SSH key. Mint its "
                        "source credential before attempting to restore the card. "
                        "The card's private key cannot be exported."
                    ),
                ).emit()
            ]
        }

    source_display = (
        str(source.path / PRIVATE)
        if source is not None
        else f"{source_box}/<GENERATION>/{PRIVATE}"
    )
    public_display = (
        str(public.path / PUBLIC)
        if public is not None
        else f"{public_box}/<GENERATION>/{PUBLIC}"
    )
    vault_note = (
        ""
        if home.vault_is_open
        else "The vault was closed when this guide was generated; unlock it first to find the latest generation under private/. "
    )

    return {
        "steps": [
            Step(
                title=f"{name}: restore the PIV copy",
                body=(
                    f"{vault_note}The vault source is `{source_display}`; its public line is "
                    f"`{public_display}`. Check serial {scoped['serial']} and "
                    f"slot {scoped['slot']} before continuing. Import replaces any key "
                    "already in that slot. Make a disposable copy of the private key "
                    "inside the open vault, convert that copy with `ssh-keygen -p -m PEM "
                    "-P '' -N '' -f COPY`, and import it with `ykman --device "
                    f"{scoped['serial']} piv keys import --pin-policy "
                    f"{scoped['pin_policy']} --touch-policy "
                    f"{scoped['touch_policy']} {scoped['slot']} "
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
