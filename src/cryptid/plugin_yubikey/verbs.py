"""The verbs core dispatches by name for the YubiKey device plugin."""

from collections.abc import Collection
from pathlib import Path
from typing import Any

from .. import _plugin_io, generations, plugins, roles
from ..cards import decimal_serial
from ..home import Home, Refused as LayoutRefused, payload_filename
from ..manual import Command, Step, generation_listing
from . import pending, provision, scope
from .constants import (
    APPLETS,
    MATERIALIZATION_HEADER,
    OPENPGP,
    PIN_CONSTRAINTS,
    PIV,
    pin_constraints,
)
from .errors import AmbiguousCard, CardNotFound, Refused
from .recipe import recipe


def materialization_key(applet: str, role: str) -> str:
    """One role's key inside the per-device materialization, namespaced by applet."""
    return f"{applet.upper()}_{role.upper().replace('-', '_')}"


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do -- the answer core can trust without running anything."""
    return {
        "contract": plugins.CONTRACT_VERSION,
        "operations": ["apply"],
        "applets": list(APPLETS),
        "artifacts": {"secret": [roles.FILE]},
        "pins": {
            applet: list(constraints) for applet, constraints in PIN_CONSTRAINTS.items()
        },
        "pinConstraints": pin_constraints(),
        "verbs": sorted(VERBS),
        "requires": {
            "plan": ["vault-unlocked", "card-present", "new-pin", "pin"],
            "apply": ["vault-unlocked", "card-present", "new-pin", "pin"],
        },
    }


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """Report proof applicability for YubiKey device secrets and materializations."""
    target = request["target"]
    kind = target["kind"]

    if kind == "materializations":
        return {
            "result": "not-applicable",
            "reason": (
                "the derived per-device file has no authenticator of its own to check; "
                "proof is a per-applet device secret's question"
            ),
        }

    if kind != "deviceSecrets":
        raise Refused(f"'{kind}' is not a target this plugin proves")

    # Not `failed`: nothing was tried and found wanting. A permanent `failed` on every
    # provisioned applet makes a clean `cryptid proof` unreachable, which teaches an
    # operator to read past the one output that is supposed to gate the ceremony.
    return {
        "result": "not-applicable",
        "reason": (
            "no non-destructive PIN check exists: neither oct nor ykman exposes "
            "one that does not also change state or spend retries on the token"
        ),
    }


def _applets_for_serial(schema: dict[str, Any], serial: str) -> tuple[str, ...]:
    """Which of this device's declared applets to check, from the schema this plugin was
    handed alongside the serial. Unknown serial (declared nowhere, or `devices` absent
    from the request's schema) falls back to every applet family this plugin knows,
    rather than refusing a check core's own precheck is entitled to make."""
    for device in schema.get("devices", {}).values():
        if decimal_serial(device.get("serial")) == serial:
            provisioned = tuple(device.get("provision", {}))
            return provisioned or APPLETS

    return APPLETS


def _openpgp_state(serial: str) -> str:
    try:
        provision.resolve_identifier(OPENPGP, serial)
    except CardNotFound:
        return "absent"
    except AmbiguousCard:
        return "ambiguous"
    except Refused:
        return "unable-to-look"

    return "present"


def _piv_state(serial: str) -> str:
    try:
        provision.require_ykman_present(serial)
    except CardNotFound:
        return "absent"
    except AmbiguousCard:
        return "ambiguous"
    except Refused:
        return "unable-to-look"

    return "present"


def card_present(request: dict[str, Any]) -> dict[str, Any]:
    """Tri-state presence check (`present`, `absent`, or `unable-to-look`) for a serial."""
    serial = decimal_serial(request["target"]["attributes"].get("serial"))

    if serial is None:
        raise Refused("card-present needs a decimal serial to check")

    checks = {OPENPGP: _openpgp_state, PIV: _piv_state}
    states = [
        checks[applet](serial)
        for applet in _applets_for_serial(request.get("schema", {}), serial)
        if applet in checks
    ]

    if "ambiguous" in states:
        return {"state": "unable-to-look"}

    if "present" in states:
        return {"state": "present"}

    if states and all(state == "absent" for state in states):
        return {"state": "absent"}

    return {"state": "unable-to-look"}


def _device_and_applet(target: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    if target["kind"] != "deviceSecrets":
        raise Refused(
            f"'{target['kind']}' is not a target this plugin's plan/apply handles"
        )

    attributes = target["attributes"]
    device, applet = attributes["device"], attributes["applet"]
    scope.check_applet(applet)

    return device, applet, attributes


def _serial(applet: str, attributes: dict[str, Any]) -> str:
    serial = decimal_serial(attributes.get("serial"))
    if serial is None:
        raise Refused(
            f"'{applet}' has no valid decimal serial to scope this operation to a single device"
        )
    return serial


def _identifier(
    applet: str, attributes: dict[str, Any], *, allow_offline: bool = False
) -> str:
    """The device identifier `provision.py`'s commands are scoped by -- refused rather
    than proceeding unscoped, given that an already-provisioned real token can be on the
    same system as the one being provisioned, and neither `ykman` nor `oct` defaults to
    "the only token attached" in a way cryptid can rely on."""
    serial = _serial(applet, attributes)
    try:
        return provision.resolve_identifier(applet, serial)
    except AmbiguousCard:
        raise
    except Refused:
        if allow_offline:
            return serial if applet == PIV else f"<card-for-serial-{serial}>"
        raise


def _retries_equal(declared: dict[str, Any], recorded: dict[str, Any]) -> bool:
    return declared.keys() == recorded.keys() and all(
        type(recorded[role]) is int and recorded[role] == declared[role]
        for role in declared
    )


def _retry_policy(
    applet: str,
    retries: dict[str, Any],
    artifact: Path,
    rotation: bool,
) -> dict[str, Any]:
    if rotation:
        current = generations.current(artifact)
        assert current is not None
        path = current.path / provision.RETRY_POLICY
        try:
            recorded = (
                _plugin_io.read_json_record(
                    path, Refused, label=f"retry policy at {path}", optional=True
                )
                or {}
            )
        except Refused as error:
            raise Refused(
                f"unreadable retry policy at {path}; inspect before authenticating"
            ) from error
        if not _retries_equal(retries, recorded):
            raise Refused(
                "retry policy changed or is unrecorded; rotation cannot reset PINs to set retries. "
                "Use a separately reviewed reprovisioning procedure"
            )
    return retries


def read_secret(
    descriptor: int, *, label: str = "secret", allow_newlines: bool = False
) -> str:
    """Read one UTF-8 secret from an inherited descriptor."""
    return _plugin_io.read_secret_fd(
        descriptor, Refused, label=label, allow_newlines=allow_newlines
    )


def _refuse_a_shut_vault(home: Home) -> None:
    """Refuse planning a device secret while the vault is closed, because a rotation
    cannot be distinguished from a destructive reset without reading current state."""
    if not home.vault_is_open:
        raise Refused(
            "the vault is shut, so what is already provisioned cannot be read, and a "
            "rotation cannot be told from a reset without it; open the vault and plan again"
        )


def _role_drift(existing: list[str], declared: list[str]) -> str | None:
    if existing != declared:
        return (
            f"PIN roles changed: recorded {existing}, declared {declared}; "
            "use a separately reviewed reprovisioning procedure"
        )
    return None


def _current_values(
    artifact: Path, names: list[str], serial: str, applet: str
) -> dict[str, str] | None:
    existing = roles.current(artifact, serial=serial, applet=applet)
    if existing is not None and (problem := _role_drift(sorted(existing), names)):
        raise Refused(problem)
    return existing


def _validate_candidate_values(applet: str, values: dict[str, str]) -> None:
    for role, value in values.items():
        constraint = scope.check_pin_name(applet, role)
        if not constraint.matches(value):
            raise Refused(
                f"the '{role}' value for {applet} does not conform: {constraint.description}"
            )


def _confirmed_pending(
    artifact: Path,
    serial: str,
    applet: str,
    retries: dict[str, Any],
    names: list[str],
) -> bool:
    saved = pending.load(artifact, serial, applet)
    if saved is None:
        return False
    saved_retries = saved.get("retries", {})
    if not isinstance(saved_retries, dict) or not _retries_equal(
        retries, saved_retries
    ):
        raise Refused(
            "retry policy changed during pending provisioning; inspect before publication"
        )
    candidate_path = artifact / pending.DIRECTORY / "candidate.env"
    if candidate_path.is_symlink():
        raise Refused(
            "pending PIN candidates file is a symlink; inspect before publication"
        )
    try:
        candidate = roles.read(candidate_path)
    except (OSError, UnicodeDecodeError, ValueError, LayoutRefused) as error:
        raise Refused(
            "unreadable pending PIN candidates; inspect before publication"
        ) from error
    if _role_drift(sorted(candidate), names):
        raise Refused(
            "PIN roles changed during pending provisioning; inspect before publication"
        )
    _validate_candidate_values(applet, candidate)
    recorded_steps = set(saved["steps"])
    if "reset" in recorded_steps:
        expected_steps = {"reset", *names}
        if retries:
            expected_steps.add("retries")
    else:
        expected_steps = set(names)
    if recorded_steps != expected_steps:
        raise Refused(
            "pending operation steps do not cover the declared provisioning; "
            "inspect before publication"
        )
    return True


def _has_pending(box: Path) -> bool:
    entry = box / pending.DIRECTORY
    return entry.exists() or entry.is_symlink()


def _intent(artifact: Path, device: str, serial: str, applet: str) -> dict:
    current = generations.current(artifact)
    return {
        "device": device,
        "serial": serial,
        "applet": applet,
        "mode": "rotate" if current else "reset",
        "generation": current.name if current else None,
    }


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """Plan provisioning or rotation for one applet, or publication of confirmed pending state."""
    device, applet, attributes = _device_and_applet(request["target"])
    names = sorted(attributes.get("pins", {}))
    retries = attributes.get("retries", {})
    home = Home(Path(request["home"]["root"]))
    _refuse_a_shut_vault(home)
    artifact = scope.device_secret_artifact(home, device, applet)
    provision.check_retries(applet, retries, attributes.get("pins", {}))
    serial = _serial(applet, attributes)
    if _confirmed_pending(artifact, serial, applet, retries, names):
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "derived",
                    "summary": f"publish confirmed {device}.{applet} values without hardware changes",
                }
            ],
        }
    intent = _intent(artifact, device, serial, applet)
    rotation = _current_values(artifact, names, serial, applet) is not None
    if rotation != (intent["mode"] == "rotate"):
        raise Refused("device secret changed while planning; plan again")
    if not names:
        raise Refused(f"{device}.{applet} must declare at least one PIN role")
    _retry_policy(applet, retries, artifact, rotation)
    identifier = _identifier(applet, attributes, allow_offline=True)

    if rotation:
        return {
            "precondition": intent,
            "requires": [
                "vault-unlocked",
                {"card-present": device},
                *({"pin": f"{device}.{applet}.{role}"} for role in names),
                *({"new-pin": f"{device}.{applet}.{role}"} for role in names),
            ],
            "actions": [
                {
                    "kind": "generative",
                    "summary": (
                        f"rotate the {applet} applet on {device}: refresh "
                        f"{', '.join(names)}"
                        f"{provision.loss_consequence(applet, names)}"
                    ),
                    "commands": provision.printable_rotation_sequence(
                        applet, names, identifier
                    ),
                }
            ],
        }

    commands = provision.printable_sequence(applet, names, identifier)
    if retries:
        commands.insert(1, provision.printable_retry(applet, serial, retries))
    return {
        "precondition": intent,
        "requires": [
            "vault-unlocked",
            {"card-present": device},
            *({"new-pin": f"{device}.{applet}.{role}"} for role in names),
        ],
        "actions": [
            {
                "kind": "generative",
                # Both axes are independent: minting values is generative, and resetting is destructive.
                "destructive": True,
                "summary": (
                    f"provision the {applet} applet on {device}: reset it"
                    f"{provision.retry_summary(retries)}"
                    f", then set {', '.join(names) if names else 'nothing'}"
                    f"{provision.loss_consequence(applet, names)}"
                ),
                "commands": commands,
            }
        ],
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Journal provisioning intent before changing the token, then publish its secrets."""
    device, applet, attributes = _device_and_applet(request["target"])
    names = sorted(attributes.get("pins", {}))
    retries = attributes.get("retries", {})
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        raise Refused("the vault is closed; a device secret has nowhere to go")

    artifact = scope.device_secret_artifact(home, device, applet)
    provision.check_retries(applet, retries, attributes.get("pins", {}))
    serial = _serial(applet, attributes)
    if _confirmed_pending(artifact, serial, applet, retries, names):
        if request.get("precondition") is not None:
            raise Refused("pending state changed after planning; plan again")
        minted = pending.finish(artifact)
        return {
            "requires": [],
            "actions": [
                {
                    "kind": "derived",
                    "summary": f"published confirmed {device}.{applet} as {minted.name}; no hardware changes",
                }
            ],
        }
    existing = _current_values(artifact, names, serial, applet)
    rotation = existing is not None
    if not names:
        raise Refused(f"{device}.{applet} must declare at least one PIN role")
    _retry_policy(applet, retries, artifact, rotation)
    delivered = request.get("secrets", {})
    new_values: dict[str, str] = {}

    for role in names:
        key = f"new-pin:{device}.{applet}.{role}"

        if key not in delivered:
            raise Refused(f"{key} was not delivered; apply cannot provision without it")

        value = read_secret(delivered[key], label=key, allow_newlines=True)
        constraint = scope.check_pin_name(applet, role)

        if not constraint.matches(value):
            raise Refused(
                f"the '{role}' value for {applet} does not conform: {constraint.description}"
            )

        new_values[role] = value

    current_values: dict[str, str] = {}

    if rotation:
        assert existing is not None
        for role in names:
            key = f"pin:{device}.{applet}.{role}"

            if key not in delivered:
                raise Refused(
                    f"{key} was not delivered; a rotation cannot authenticate to the "
                    "token without the value in force"
                )

            current_values[role] = read_secret(delivered[key], label=key)
            if current_values[role] != existing[role]:
                raise Refused(
                    f"delivered '{key}' does not match the recorded vault value for "
                    f"{device}.{applet}.{role}; stop before authenticating"
                )

    intent = _intent(artifact, device, serial, applet)
    if request.get("precondition") != intent or rotation != (
        intent["mode"] == "rotate"
    ):
        raise Refused("missing or stale device secret approval; plan again")

    identifier = _identifier(applet, attributes)
    if applet == OPENPGP and not rotation and retries:
        provision.require_ykman_present(serial)
    if rotation:
        steps = provision.rotation_commands(
            applet, identifier, current_values, new_values
        )
        labels = names
    else:
        steps = provision.commands(applet, identifier, new_values)
        labels = ["reset", *names]
        if retries:
            steps.insert(1, provision.retry_step(applet, serial, retries))
            labels.insert(1, "retries")
    if intent != _intent(artifact, device, serial, applet):
        raise Refused("device secret changed before provisioning; plan again")
    directory, record = pending.start(
        artifact,
        serial,
        applet,
        labels,
        existing or {},
        new_values,
        retries=retries,
    )
    redactions = (
        *current_values.values(),
        *new_values.values(),
        *provision.DEFAULTS[applet].values(),
    )
    for label, step in zip(labels, steps, strict=True):
        record["steps"][label] = "attempted"
        pending.write(directory, record)
        try:
            step()
        except BaseException as error:
            detail = _plugin_io.redact_secrets(str(error), redactions).strip()
            cause = f" ({detail})" if detail else ""
            raise Refused(
                f"{device}.{applet} step {label} has an uncertain outcome{cause}; "
                f"preserved current and candidate values at {directory}; "
                "do not retry or guess PINs"
            ) from error
        record["steps"][label] = "confirmed"
        pending.write(directory, record)
    minted = pending.finish(artifact)
    summary = (
        f"{'rotated' if rotation else 'provisioned'} {device}.{applet} as {minted.name}"
    )

    return {
        "requires": [],
        "actions": [
            {"kind": "generative", "destructive": not rotation, "summary": summary}
        ],
    }


def probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality for one applet's device secret or the derived per-device file."""
    target = request["target"]

    if target["kind"] == "materializations":
        return materialization_probe(request)

    device, applet, attributes = _device_and_applet(target)
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", f"{device}/{applet}")

    observed: dict[str, Any] = {"generation": None, "roles": None}

    if home.vault_is_open and _has_pending(box):
        current = generations.current(box)
        observed["generation"] = current.name if current else None
        return {
            "requires": [],
            "actions": [],
            "observed": {**observed, "pending": str(box / pending.DIRECTORY)},
            "facts": {"exists": current is not None},
            "findings": [
                {
                    "level": "problem",
                    "name": "yubikey-provision-matches",
                    "message": (
                        f"{device}.{applet} has pending hardware state; inspect "
                        f"{box / pending.DIRECTORY}; do not guess PINs or retry provisioning"
                    ),
                }
            ],
        }

    findings: list[dict[str, str]] = []
    secret_unreadable = False

    if home.vault_is_open:
        current = generations.current(box)
        observed["generation"] = current.name if current else None
        if current is not None:
            try:
                secret = roles.current(
                    box, serial=attributes.get("serial"), applet=applet
                )
            except (LayoutRefused, OSError, UnicodeDecodeError) as error:
                secret_unreadable = True
                findings.append(
                    {
                        "level": "problem",
                        "message": f"{device}.{applet}: unreadable device secret: {error}",
                        "name": "yubikey-provision-matches",
                    }
                )
            else:
                observed["roles"] = sorted(secret) if secret is not None else None

    exists: bool | None = observed["generation"] is not None

    if not home.vault_is_open:
        # A device secret has no public half, so a closed vault leaves existence unknown.
        exists = None
        findings.append(
            {
                "level": "warning",
                "message": (
                    "the vault is closed, and a device secret has no public half to "
                    "read; this run could not observe anything"
                ),
                "name": "yubikey-vault-closed-unreadable",
            }
        )
    elif exists and not secret_unreadable:
        declared = sorted(attributes.get("pins", {}))
        retries = attributes.get("retries", {})
        retry_ok = True
        try:
            provision.check_retries(applet, retries, attributes.get("pins", {}))
            _retry_policy(applet, retries, box, rotation=True)
        except Refused as error:
            retry_ok = False
            findings.append(
                {
                    "level": "problem",
                    "message": str(error),
                    "name": "yubikey-provision-matches",
                }
            )

        if problem := _role_drift(observed["roles"], declared):
            findings.append(
                {
                    "level": "problem",
                    "message": f"{device}.{applet}: {problem}",
                    "name": "yubikey-provision-matches",
                }
            )
        elif retry_ok:
            findings.append(
                {
                    "level": "ok",
                    "message": f"{device}.{applet} holds every declared PIN-like value",
                    "name": "yubikey-provision-matches",
                }
            )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": exists},
        "findings": findings,
    }


def _materialization_values(
    home: Home,
    device: str,
    members: list[str],
    serial: str | None,
    *,
    skip: Collection[str] = (),
) -> tuple[dict[str, str], list[str]]:
    values: dict[str, str] = {}
    missing = []
    for applet in members:
        if applet in skip:
            continue
        secret = roles.current(
            scope.device_secret_artifact(home, device, applet),
            serial=serial,
            applet=applet,
        )
        if secret is None:
            missing.append(applet)
            continue
        for role, value in secret.items():
            values[materialization_key(applet, role)] = value
    return values, missing


def _materialization_payload(values: dict[str, str]) -> str:
    return MATERIALIZATION_HEADER + "\n" + roles.render(values)


def _materialization_current(box: Path, output: str, payload: str) -> bool:
    current = generations.current(box)
    if current is None:
        return False
    path = current.path / output
    if not path.is_file() or path.is_symlink():
        return False
    try:
        return path.read_bytes() == payload.encode("utf-8")
    except OSError:
        return False


def materialization_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality of a device's materialization against its member device secrets."""
    target = request["target"]
    attributes = target["attributes"]
    device = target["name"]
    members = sorted(attributes["members"])
    for applet in members:
        scope.check_applet(applet)
    output = payload_filename(attributes["output"])
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", device)

    observed: dict[str, Any] = {"generation": None, "roles": None}
    merged: dict[str, str] | None = None
    merged_bytes: bytes | None = None
    findings: list[dict[str, str]] = []

    if home.vault_is_open:
        current = generations.current(box)
        observed["generation"] = current.name if current else None

        if current is not None:
            path = current.path / output
            if path.is_symlink():
                findings.append(
                    {
                        "level": "problem",
                        "message": f"{current.name}/{output} is a symlink; apply to rebuild it",
                        "name": "yubikey-materialization",
                    }
                )
            elif path.is_file():
                try:
                    merged_bytes = path.read_bytes()
                    merged = roles.parse(merged_bytes.decode("utf-8"))
                    observed["roles"] = sorted(merged)
                except (OSError, UnicodeDecodeError, LayoutRefused) as error:
                    findings.append(
                        {
                            "level": "problem",
                            "message": f"{current.name}/{output} is unreadable: {error}; apply to rebuild it",
                            "name": "yubikey-materialization",
                        }
                    )
            else:
                findings.append(
                    {
                        "level": "problem",
                        "message": f"{current.name} does not contain the declared file {output}; apply to rebuild it",
                        "name": "yubikey-materialization-missing",
                    }
                )

    exists: bool | None = merged is not None

    if not home.vault_is_open:
        # No public half exists, so a closed vault leaves existence unknown.
        exists = None
        findings.append(
            {
                "level": "warning",
                "message": (
                    "the vault is closed, and this file is entirely secret material; "
                    "this run could not observe anything"
                ),
                "name": "yubikey-vault-closed-unreadable",
            }
        )
    else:
        expected: dict[str, str] = {}
        unprovisioned: list[str] = []
        member_errors = False
        for applet in members:
            member_box = scope.device_secret_artifact(home, device, applet)
            if _has_pending(member_box):
                member_errors = True
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"{device}.{applet} has pending hardware state at "
                            f"{member_box / pending.DIRECTORY}; reconcile before trusting {output}"
                        ),
                        "name": "yubikey-materialization",
                    }
                )
                continue
            try:
                secret = roles.current(
                    member_box, serial=attributes.get("serial"), applet=applet
                )
            except (LayoutRefused, OSError, UnicodeDecodeError) as error:
                member_errors = True
                findings.append(
                    {
                        "level": "problem",
                        "message": f"{device}.{applet} could not be read: {error}",
                        "name": "yubikey-materialization",
                    }
                )
                continue
            if secret is None:
                unprovisioned.append(applet)
                continue
            for role, value in secret.items():
                expected[materialization_key(applet, role)] = value

        findings += [
            {
                "level": "problem",
                "message": (
                    f"{device}.{applet} has no device secret yet; "
                    f"{output} cannot reflect it"
                ),
                "name": "yubikey-materialization-unprovisioned",
            }
            for applet in unprovisioned
        ]

        if exists and not unprovisioned and not member_errors:
            # Compare values (and canonical payload bytes), not only role names.
            if expected != merged or merged_bytes != _materialization_payload(
                expected
            ).encode("utf-8"):
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"{output} does not match its members' "
                            "current device secrets; this needs a plan and an apply, "
                            "and verify will not heal it"
                        ),
                        "name": "yubikey-materialization",
                    }
                )
            else:
                findings.append(
                    {
                        "level": "ok",
                        "message": (
                            f"{output} matches its members' current device secrets"
                        ),
                        "name": "yubikey-materialization",
                    }
                )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": exists},
        "findings": findings,
    }


def materialization_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What materializing this device would do: merge every declared applet's current
    device secret into one operator-facing file."""
    target = request["target"]
    attributes = target["attributes"]
    device = target["name"]
    members = sorted(attributes["members"])
    for applet in members:
        scope.check_applet(applet)
    output = payload_filename(attributes["output"])
    home = Home(Path(request["home"]["root"]))

    if home.vault_is_open:
        promised = set(request.get("promised", []))
        promised_applets = {
            applet for applet in members if f"{device}.{applet}" in promised
        }
        values, missing = _materialization_values(
            home, device, members, attributes.get("serial"), skip=promised_applets
        )
        if missing:
            raise Refused(
                f"{device} cannot be materialized yet: {', '.join(missing)} not provisioned"
            )
        if not promised_applets:
            box = scope.materialization_artifact(home, device)
            if _materialization_current(box, output, _materialization_payload(values)):
                return {"requires": [], "actions": []}

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merge {len(members)} applet('s) device secret(s) into {output}"
                ),
            }
        ],
    }


def materialization_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Materialize the device: merge every declared applet's current device secret."""
    target = request["target"]
    attributes = target["attributes"]
    output = payload_filename(attributes["output"])
    device = target["name"]
    members = sorted(attributes["members"])
    for applet in members:
        scope.check_applet(applet)
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        raise Refused("the vault is closed; a materialization has nowhere to go")

    values, missing = _materialization_values(
        home, device, members, attributes.get("serial")
    )
    if missing:
        raise Refused(
            f"{device} cannot be materialized yet: {', '.join(missing)} not provisioned"
        )

    box = scope.materialization_artifact(home, device)
    payload = _materialization_payload(values)
    if _materialization_current(box, output, payload):
        return {"requires": [], "actions": []}

    with generations.stage(box) as staged:
        pending.write_secret(staged.path / output, payload)
        minted = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": f"materialized {device} as {minted.name}/{output}",
            }
        ],
    }


def _pending_recovery_step(device: str, applet: str, box: Path) -> Step:
    pending_dir = box / pending.DIRECTORY
    return Step(
        title=f"{device}.{applet}: reconcile pending hardware state first",
        body=(
            f"An interrupted provisioning or rotation journal exists at `{pending_dir}`. "
            "Do not guess PINs or re-run a reset. Inspect `operation.json` to see which "
            "step was attempted, compare `current.env` and `candidate.env` literally, "
            "and confirm the live token state with native tools before authenticating."
        ),
        commands=(
            Command(
                ("ls", "-la", str(pending_dir)), "inspect the pending journal directory"
            ),
            Command(
                ("cat", str(pending_dir / pending.RECORD)),
                "inspect recorded step status",
            ),
        ),
    )


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this device's material with cryptid gone, rendered from on-disk state."""
    target = request["target"]

    if target["kind"] == "materializations":
        return materialization_recover(request)

    device, applet, _ = _device_and_applet(target)
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", f"{device}/{applet}")

    if not home.vault_is_open:
        return {
            "steps": [
                Step(
                    title=f"{device}.{applet}: unlock the vault to read device secrets",
                    body=(
                        f"The vault is closed, so `{box}` could not be inspected when "
                        "this guide was generated. After unlocking the vault, the latest "
                        f"`<when>@<n>` directory under `{box}` holds `{roles.FILE}` as "
                        "plain `role=value` data (never source or eval it)."
                    ),
                    commands=(generation_listing(box, "the versions of this file"),),
                ).emit()
            ]
        }

    steps: list[Step] = []
    if _has_pending(box):
        steps.append(_pending_recovery_step(device, applet, box))

    current = generations.current(box)
    if current is None:
        if not steps:
            steps.append(
                Step(
                    title=f"{device}.{applet}: nothing has been provisioned yet",
                    body=(
                        "This applet is declared but has no device secret on file, so "
                        "there is nothing here to recover."
                    ),
                )
            )
        return {"steps": [step.emit() for step in steps]}

    where = Step(
        title=f"{device}.{applet}: where the material is",
        body=(
            f"Every version of this applet's PIN-like values is a directory named "
            f"`<when>@<n>`, ordered by numeric `<n>` with the current generation last, under {box}. It holds `{roles.FILE}`, plain "
            "`role=value` text -- no cryptid tooling needed to read it."
        ),
        commands=(generation_listing(box, "the versions of this file"),),
    )

    payload = current.path / roles.FILE
    role_names: list[str] = []
    if payload.is_file() and not payload.is_symlink():
        try:
            role_names = sorted(roles.read(payload))
        except (OSError, UnicodeDecodeError, LayoutRefused):
            role_names = []

    read = Step(
        title=f"{device}.{applet}: read what it is",
        body=(
            f"`{roles.FILE}` names every PIN-like value this applet needs, by role -- "
            "`user`/`admin` for OpenPGP, `pin`/`puk`/`management-key` for PIV. `cat` it "
            "as plain data. Never source or eval this file. The commands below select "
            "one literal value without interpreting shell syntax; their output is secret."
        ),
        commands=tuple(read_role_command(payload, role) for role in role_names),
    )

    steps.extend((where, read))
    return {"steps": [step.emit() for step in steps]}


def materialization_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use a device's merged file with cryptid gone."""
    target = request["target"]
    attributes = target["attributes"]
    device = target["name"]
    output_name = payload_filename(attributes["output"])
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", device)

    if not home.vault_is_open:
        return {
            "steps": [
                Step(
                    title=f"{device}: unlock the vault to read the materialized file",
                    body=(
                        f"The vault is closed, so `{box}` could not be inspected when "
                        "this guide was generated. After unlocking the vault, the latest "
                        f"`<when>@<n>` directory under `{box}` holds `{output_name}` as "
                        "plain `KEY=value` data (never source or eval it)."
                    ),
                    commands=(generation_listing(box, "the versions of this file"),),
                ).emit()
            ]
        }

    current = generations.current(box)

    if current is None:
        return {
            "steps": [
                Step(
                    title=f"{device}: nothing has been materialized yet",
                    body=(
                        "This device's merged file has never been built, so there is "
                        "nothing here to recover. Each applet's own device secret, if "
                        "any, is recovered from its own deviceSecrets target."
                    ),
                ).emit()
            ]
        }

    output = current.path / output_name

    where = Step(
        title=f"{device}: where the material is",
        body=(
            f"Every version of this file is a directory named `<when>@<n>`, newest "
            f"last, under {box}. It holds `{output_name}`, one `KEY=value` "
            "line per PIN-like value across every provisioned applet, namespaced by "
            "applet so two applets never collide on a role name."
        ),
        commands=(generation_listing(box, "the versions of this file"),),
    )

    read = Step(
        title=f"{device}: read what it is",
        body=(
            "The file is plain data, not shell code. Never source or eval it. "
            "Read a value literally and supply it at the corresponding native tool's "
            "prompt. Printing this file exposes every secret in the terminal."
        ),
        commands=(Command(("cat", str(output))),),
    )

    return {"steps": [step.emit() for step in (where, read)]}


def read_role_command(payload: Path, role: str) -> Command:
    return Command(
        (
            "awk",
            "-v",
            f"role={role}",
            'index($0, role "=") == 1 { print substr($0, length(role) + 2); exit }',
            str(payload),
        ),
        f"read {role} literally; output is secret",
    )


def _dispatch_plan(request: dict[str, Any]) -> dict[str, Any]:
    if request["target"]["kind"] == "materializations":
        return materialization_plan(request)

    return plan(request)


def _dispatch_apply(request: dict[str, Any]) -> dict[str, Any]:
    if request["target"]["kind"] == "materializations":
        return materialization_apply(request)

    return apply(request)


VERBS = {
    "recipe": recipe,
    "describe": describe,
    "plan": _dispatch_plan,
    "apply": _dispatch_apply,
    "probe": probe,
    "recover": recover,
    "proof": proof,
    "proof-plan": lambda _request: {"requires": []},
    "card-present": card_present,
}
