"""Import a vault-minted ECDSA SSH signing key into a YubiKey PIV slot."""

import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .. import _plugin_io, artifact, cards, generations, interaction
from ..cards import decimal_serial
from ..home import Home
from ..manual import Step, generation_listing
from . import scope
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

VALID_SLOTS = frozenset(
    {"9a", "9c", "9d", "9e", *(f"{value:02x}" for value in range(0x82, 0x96))}
)
PIN_POLICIES = frozenset({"never", "once", "always"})
TOUCH_POLICIES = frozenset({"never", "always", "cached"})


def check(target: dict[str, Any], schema: dict[str, Any]) -> dict[str, str]:
    attributes = target["attributes"]
    credential = schema.get("credentials", {}).get(attributes["credential"])
    config = attributes.get("config") or {}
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
    slot = config.get("slot")
    pin_policy = config.get("pinPolicy")
    touch_policy = config.get("touchPolicy")
    if None in (slot, pin_policy, touch_policy):
        raise Refused(
            f"'{target['name']}' PIV landing needs slot, pinPolicy, and touchPolicy"
        )
    if not isinstance(slot, str) or slot not in VALID_SLOTS:
        raise Refused(
            f"'{target['name']}' declares invalid PIV slot {slot!r}; "
            "expected 9a, 9c, 9d, 9e, or 82-95"
        )
    if not isinstance(pin_policy, str) or pin_policy not in PIN_POLICIES:
        raise Refused(
            f"'{target['name']}' declares invalid PIV pinPolicy {pin_policy!r}; "
            f"expected one of {', '.join(sorted(PIN_POLICIES))}"
        )
    if not isinstance(touch_policy, str) or touch_policy not in TOUCH_POLICIES:
        raise Refused(
            f"'{target['name']}' declares invalid PIV touchPolicy {touch_policy!r}; "
            f"expected one of {', '.join(sorted(TOUCH_POLICIES))}"
        )
    return {
        "credential": attributes["credential"],
        "device": attributes["device"],
        "serial": serial,
        "slot": slot,
        "pin_policy": pin_policy,
        "touch_policy": touch_policy,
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
    name = request["target"]["name"]
    _, record = _record(home, name)
    reset_authorized = f"{scoped['device']}.{APPLET}" in request.get(
        "prior_destructive", []
    )
    if record is None or reset_authorized:
        return False
    if artifact.promised_side(
        request.get("promised", []), scoped["credential"], "public"
    ):
        raise Refused(
            f"'{name}' already has a recorded PIV import and its source credential "
            f"'{scoped['credential']}' is changing; reset {scoped['device']}.{APPLET} "
            "explicitly before replacing it"
        )
    if not _matches(record, scoped, line):
        raise Refused(
            f"'{name}' differs from the recorded PIV source or slot policy. "
            "Investigate the existing import before replacing it"
        )
    return True


def _proof_wait(scoped: dict[str, str]) -> interaction.Wait:
    return interaction.Wait(
        scoped["device"],
        f"PIV signing proof (slot {scoped['slot']})",
        scoped["touch_policy"],
        "declared",
        operation="ssh.piv.sign",
    )


def _proof_requirements(
    scoped: dict[str, str], *, needs_vault: bool = False
) -> list[Any]:
    device = scoped["device"]
    needs: list[Any] = []
    if needs_vault or scoped["pin_policy"] != "never":
        needs.append("vault-unlocked")
    needs.append({"card-present": device})
    if scoped["pin_policy"] != "never":
        needs.append({"pin": f"{device}.{APPLET}.pin"})
    if scoped["touch_policy"] != "never":
        needs.append(_proof_wait(scoped).requirement())
    return needs


def certificate_name(target_name: str) -> str:
    return target_name[:64] or "cryptid-ssh-piv"


def _build_slot_certificate(private_key: Any, target_name: str) -> Any:
    """Build a self-signed X.509 v3 certificate in memory so PKCS#11 callers
    (`libykcs11`, `opensc-pkcs11`, OpenSSH `-D`) discover the imported PIV key."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    common_name = certificate_name(target_name)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "cryptid"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=36500))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )


def _import_key(
    scoped: dict[str, str],
    management_key: str,
    private_path: Path,
    *,
    expected_line: str | None = None,
    target_name: str = "cryptid-ssh-piv",
) -> None:
    """Import an OpenSSH ECDSA P-256 private key and matching self-signed X.509
    certificate via `yubikit.piv.PivSession`."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
        load_ssh_private_key,
        load_ssh_public_key,
    )
    from yubikit.core.smartcard import SW, ApduError, SmartCardConnection
    from yubikit.piv import OBJECT_ID, PIN_POLICY, SLOT, TOUCH_POLICY, PivSession

    key_bytes = cards.decode_piv_management_key(management_key, Refused)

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

    if expected_line is not None:
        try:
            expected_pub = load_ssh_public_key(expected_line.encode())
        except ValueError as error:
            raise Refused(
                f"could not parse source SSH public key for PIV import: {error}"
            ) from error
        if (
            not isinstance(expected_pub, ec.EllipticCurvePublicKey)
            or expected_pub.curve.name != "secp256r1"
            or private_key.public_key().public_bytes(
                Encoding.X962, PublicFormat.UncompressedPoint
            )
            != expected_pub.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        ):
            raise Refused(
                "source SSH private key does not match its recorded public key; "
                "refusing PIV import"
            )

    certificate = _build_slot_certificate(private_key, target_name)
    slot_enum = SLOT(int(scoped["slot"], 16))

    try:
        device = cards.connect_yubikey(scoped["serial"], Refused)
        with device.open_connection(SmartCardConnection) as connection:
            session = PivSession(connection)
            # A failed import can leave a private key without a certificate.
            # Only the specific absence status for each object permits writing.
            try:
                session.get_slot_metadata(slot_enum)
            except ApduError as error:
                if error.sw != SW.REFERENCE_DATA_NOT_FOUND:
                    raise
            else:
                raise Refused(
                    f"PIV slot {scoped['slot']} already holds a key; refusing to overwrite"
                )
            try:
                session.get_object(OBJECT_ID.from_slot(slot_enum))
            except ApduError as error:
                if error.sw != SW.FILE_NOT_FOUND:
                    raise
            else:
                raise Refused(
                    f"PIV slot {scoped['slot']} already holds certificate data; refusing to overwrite"
                )
            session.authenticate(key_bytes)
            session.put_key(
                slot_enum,
                private_key,
                PIN_POLICY[scoped["pin_policy"].upper()],
                TOUCH_POLICY[scoped["touch_policy"].upper()],
            )
            session.put_certificate(slot_enum, certificate)
    except Refused as error:
        raise Refused(
            _plugin_io.redact_secrets(str(error), [management_key])
        ) from error
    except cards.piv_errors() as error:
        detail = _plugin_io.redact_secrets(str(error), [management_key])
        raise Refused(f"PIV key import failed: {detail}") from error


def _challenge(
    scoped: dict[str, str],
    pin: str | None,
    line: str,
    *,
    request: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Verify the slot certificate and sign a challenge with the declared token."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
        load_ssh_public_key,
    )
    from yubikit.core.smartcard import ApduError, SmartCardConnection
    from yubikit.piv import KEY_TYPE, PIN_POLICY, SLOT, TOUCH_POLICY, PivSession

    try:
        public = load_ssh_public_key(line.encode())
    except ValueError:
        return False, "the recorded SSH public key cannot be parsed"
    if (
        not isinstance(public, ec.EllipticCurvePublicKey)
        or public.curve.name != "secp256r1"
    ):
        return False, "the recorded public key is not ECDSA P-256"

    slot_enum = SLOT(int(scoped["slot"], 16))
    expected_point = public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)

    try:
        device = cards.connect_yubikey(scoped["serial"], Refused)
        with device.open_connection(SmartCardConnection) as connection:
            session = PivSession(connection)
            try:
                cert = session.get_certificate(slot_enum)
            except (ApduError, ValueError, TypeError) as error:
                return (
                    False,
                    f"PIV slot {scoped['slot']} is missing a valid X.509 certificate: {error}",
                )
            cert_pub = cert.public_key()
            if (
                not isinstance(cert_pub, ec.EllipticCurvePublicKey)
                or cert_pub.curve.name != "secp256r1"
                or cert_pub.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
                != expected_point
            ):
                return (
                    False,
                    f"PIV slot {scoped['slot']} certificate does not match the recorded SSH public key",
                )
            metadata = session.get_slot_metadata(slot_enum)
            if (
                metadata.pin_policy != PIN_POLICY[scoped["pin_policy"].upper()]
                or metadata.touch_policy != TOUCH_POLICY[scoped["touch_policy"].upper()]
            ):
                return (
                    False,
                    f"PIV slot {scoped['slot']} PIN or touch policy differs from the declaration",
                )
            if scoped["pin_policy"] != "never":
                if not pin:
                    return False, "PIV PIN is required for this slot policy"
                session.verify_pin(pin)
            challenge = secrets.token_bytes(32)
            if request is not None:
                interaction.touch(
                    request,
                    phase=_proof_wait(scoped).phase,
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
                slot_enum,
                KEY_TYPE.ECCP256,
                challenge,
                hashes.SHA256(),
            )
            public.verify(signature, challenge, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False, "the PIV slot signed with a different key"
    except Refused as error:
        return False, str(error)
    except cards.piv_errors() as error:
        detail = _plugin_io.redact_secrets(str(error), [pin] if pin else [])
        return False, f"PIV signature check failed: {detail}"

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
            *_proof_requirements(scoped, needs_vault=True),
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
        consumed.add(mgmt_key)
        management_key = _secret(request, scoped["device"], "management-key")
        pin: str | None = None
        if scoped["pin_policy"] != "never":
            pin_key = f"pin:{scoped['device']}.{APPLET}.pin"
            consumed.add(pin_key)
            pin = _secret(request, scoped["device"], "pin")

        _import_key(
            scoped,
            management_key,
            source.path / PRIVATE,
            expected_line=line,
            target_name=request["target"]["name"],
        )

        proved, reason = _challenge(scoped, pin, line, request=request)
        if not proved:
            raise Refused(f"PIV import completed but proof failed: {reason}")

        record = {**scoped, "line": line}
        with generations.stage(
            scope.public_artifact(home, request["target"]["name"])
        ) as staged:
            _plugin_io.write_json_record(
                staged.path / LANDING_RECORD, record, mode=0o644
            )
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
            consumed.add(pin_key)
            try:
                pin = _secret(request, scoped["device"], "pin")
            except Refused as error:
                return {"result": "failed", "reason": str(error)}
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
                    f"COPY`. Then generate a self-signed certificate from COPY with "
                    f"`openssl req -new -x509 -key COPY -subj '/O=cryptid/CN={name[:64]}' "
                    "-days 36500 -out CERT.pem` and install it with `ykman --device "
                    f"{scoped['serial']} piv certificates import {scoped['slot']} CERT.pem` "
                    "so PKCS#11 callers (OpenSSH `-D`) can discover the slot key. "
                    "Supply the PIV management key when prompted. Delete COPY and CERT.pem "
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
