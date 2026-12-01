"""The verbs core dispatches by name: `describe`, `plan`, `apply`, `probe`, `export`."""

import json
import os
from pathlib import Path
from typing import Any

from .. import generations, plugins, roles
from ..cards import decimal_serial
from ..home import Home, Refused as LayoutRefused, payload_filename
from ..manual import Command, Step, generation_listing
from . import pending, provision, scope, tool
from .constants import (
    APPLETS,
    MATERIALIZATION_HEADER,
    OPENPGP,
    PIV,
    PIN_CONSTRAINTS,
    pin_constraints,
)
from .errors import Refused
from .recipe import recipe


def materialization_key(applet: str, role: str) -> str:
    """One role's key inside the per-device materialization: namespaced by applet so two."""
    return f"{applet.upper()}_{role.upper().replace('-', '_')}"


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do -- the answer core can trust without running anything."""
    return {
        "contract": plugins.CONTRACT_VERSION,
        "operations": ["apply"],
        "applets": list(APPLETS),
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
    """A device secret's `proof` costs a retry decrement, not a touch, and only applies to."""
    target = request["target"]

    if target["kind"] != "deviceSecrets":
        return {
            "result": "not-applicable",
            "reason": (
                "the derived per-device file has no authenticator of its own to check; "
                "proof is a per-applet device secret's question"
            ),
        }

    # Not `failed`: nothing was tried and found wanting. A permanent `failed` on every
    # provisioned applet makes a clean `cryptid proof` unreachable, which teaches an
    # operator to read past the one output that is supposed to gate the ceremony.
    return {
        "result": "not-applicable",
        "reason": "no non-destructive PIN check exists: neither the pinned oct nor ykman "
        "exposes one that does not also change or spend something on the token (verified "
        "against both CLIs' full command trees, see this function's docstring)",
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
    except Refused as error:
        # `resolve_identifier` raises this exact message for "looked, nothing with that
        if f"no oct card found with serial '{serial}'" in str(error):
            return "absent"

        return "unable-to-look"

    return "present"


def _piv_state(serial: str) -> str:
    try:
        listing = tool.ykman("list", "--serials")
    except Refused:
        return "unable-to-look"

    serials = {decimal_serial(line.strip()) for line in listing.splitlines()}
    return "present" if serial in serials else "absent"


def card_present(request: dict[str, Any]) -> dict[str, Any]:
    """The tri-state settled: `present` / `absent` / `unable-to-look` for the."""
    serial = decimal_serial(request["target"]["attributes"].get("serial"))

    if serial is None:
        raise Refused("card-present needs a decimal serial to check")

    checks = {OPENPGP: _openpgp_state, PIV: _piv_state}
    states = [
        checks[applet](serial)
        for applet in _applets_for_serial(request.get("schema", {}), serial)
        if applet in checks
    ]

    if "present" in states:
        return {"state": "present"}

    if states and all(state == "absent" for state in states):
        return {"state": "absent"}

    return {"state": "unable-to-look"}


def _device_and_applet(target: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    if target["kind"] != "deviceSecrets":
        raise Refused(
            f"'{target['kind']}' is not a target this plugin's plan/apply handles yet; "
            "only a deviceSecrets target's initial provisioning is implemented"
        )

    attributes = target["attributes"]
    device, applet = attributes["device"], attributes["applet"]
    scope.check_applet(applet)

    return device, applet, attributes


def _identifier(applet: str, attributes: dict[str, Any]) -> str:
    """The device identifier `provision.py`'s commands are scoped by -- refused rather
    than proceeding unscoped, given that an already-provisioned real token can be on the
    same system as the one being provisioned, and neither `ykman` nor `oct` defaults to
    "the only token attached" in a way cryptid can rely on."""
    serial = attributes.get("serial")

    if not serial:
        raise Refused(
            f"'{applet}' has no serial to scope this operation to a single device"
        )

    return provision.resolve_identifier(applet, serial)


def _retry_policy(attributes: dict, artifact: Path, rotation: bool) -> dict:
    retries = attributes.get("retries", {})
    provision.check_retries(attributes["applet"], retries, attributes.get("pins", {}))
    if rotation:
        current = generations.current(artifact)
        assert current is not None
        path = current.path / provision.RETRY_POLICY
        try:
            recorded = json.loads(path.read_text()) if path.exists() else {}
        except (OSError, ValueError) as error:
            raise Refused(
                f"unreadable retry policy at {path}; inspect before authenticating"
            ) from error
        if retries != recorded:
            raise Refused(
                "retry policy changed or is unrecorded; rotation cannot reset PINs to set retries. "
                "Use a separately reviewed reprovisioning procedure"
            )
    return retries


def read_secret(descriptor: int) -> str:
    """The bytes core delivered under one descriptor, decoded. Read once: the descriptor
    is a pipe, not a file, and there is nothing to seek back to."""
    with os.fdopen(descriptor, "rb") as stream:
        return stream.read().decode()


def _refuse_a_shut_vault(home: Home) -> None:
    """`plan` may overstate the work it would do and must never understate it, and it may."""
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


def _current_values(artifact: Path, names: list[str]) -> dict[str, str] | None:
    existing = roles.current(artifact)
    if existing is not None and (problem := _role_drift(sorted(existing), names)):
        raise Refused(problem)
    return existing


def _confirmed_pending(
    artifact: Path, attributes: dict[str, Any], names: list[str]
) -> bool:
    saved = pending.load(artifact, attributes.get("serial"), attributes["applet"])
    if saved is None:
        return False
    if saved.get("retries", {}) != attributes.get("retries", {}):
        raise Refused(
            "retry policy changed during pending provisioning; inspect before publication"
        )
    try:
        candidate = roles.read(artifact / pending.DIRECTORY / "candidate.env")
    except (OSError, ValueError, LayoutRefused) as error:
        raise Refused(
            "unreadable pending PIN candidates; inspect before publication"
        ) from error
    if _role_drift(sorted(candidate), names):
        raise Refused(
            "PIN roles changed during pending provisioning; inspect before publication"
        )
    return True


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do: a rotation if the applet is already provisioned with."""
    device, applet, attributes = _device_and_applet(request["target"])
    names = sorted(attributes.get("pins", {}))
    home = Home(Path(request["home"]["root"]))
    _refuse_a_shut_vault(home)
    artifact = scope.device_secret_artifact(home, device, applet)
    provision.check_retries(
        applet, attributes.get("retries", {}), attributes.get("pins", {})
    )
    if _confirmed_pending(artifact, attributes, names):
        return {
            "requires": ["vault-unlocked"],
            "actions": [
                {
                    "kind": "derived",
                    "summary": f"publish confirmed {device}.{applet} values without hardware changes",
                }
            ],
        }
    rotation = _current_values(artifact, names) is not None
    retries = _retry_policy(attributes, artifact, rotation)
    if rotation and not names:
        return {"requires": [], "actions": []}
    identifier = _identifier(applet, attributes)

    if rotation:
        return {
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
                        f"{', '.join(names) if names else 'nothing'}"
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
        commands.insert(
            1, provision.printable_retry(applet, attributes["serial"], retries)
        )
    return {
        "requires": [
            "vault-unlocked",
            {"card-present": device},
            *({"new-pin": f"{device}.{applet}.{role}"} for role in names),
        ],
        "actions": [
            {
                "kind": "generative",
                # Both axes, and they are independent: minting the values is generative,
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
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        raise Refused("the vault is closed; a device secret has nowhere to go")

    artifact = scope.device_secret_artifact(home, device, applet)
    provision.check_retries(
        applet, attributes.get("retries", {}), attributes.get("pins", {})
    )
    if _confirmed_pending(artifact, attributes, names):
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
    existing = _current_values(artifact, names)
    rotation = existing is not None
    retries = _retry_policy(attributes, artifact, rotation)
    if rotation and not names:
        return {"requires": [], "actions": []}
    delivered = request.get("secrets", {})
    new_values: dict[str, str] = {}

    for role in names:
        key = f"new-pin:{device}.{applet}.{role}"

        if key not in delivered:
            raise Refused(f"{key} was not delivered; apply cannot provision without it")

        value = read_secret(delivered[key])
        pattern, description = scope.check_pin_name(applet, role)

        if (
            not pattern.fullmatch(value)
            or len(value.encode()) > pin_constraints()[applet][role]["maxBytes"]
        ):
            raise Refused(
                f"the '{role}' value for {applet} does not conform: {description}"
            )

        new_values[role] = value

    current_values: dict[str, str] = {}

    if rotation:
        for role in names:
            key = f"pin:{device}.{applet}.{role}"

            if key not in delivered:
                raise Refused(
                    f"{key} was not delivered; a rotation cannot authenticate to the "
                    "token without the value in force"
                )

            current_values[role] = read_secret(delivered[key])

    identifier = _identifier(applet, attributes)
    if rotation:
        steps = provision.rotation_commands(
            applet, identifier, current_values, new_values
        )
        labels = names
    else:
        steps = provision.commands(applet, identifier, new_values)
        labels = ["reset", *names]
        if retries:
            steps.insert(1, provision.retry_step(applet, attributes["serial"], retries))
            labels.insert(1, "retries")
    directory, record = pending.start(
        artifact,
        attributes["serial"],
        applet,
        labels,
        existing or {},
        new_values,
        retries=retries,
    )
    for label, step in zip(labels, steps, strict=True):
        record["steps"][label] = "attempted"
        pending.write(directory, record)
        try:
            step()
        except BaseException as error:
            raise Refused(
                f"{device}.{applet} step {label} has an uncertain outcome; preserved current and candidate values at {directory}; do not retry or guess PINs"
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
    """Observed reality: which target kind decides whether that is one applet's device
    secret or the derived per-device materialization."""
    target = request["target"]

    if target["kind"] == "materializations":
        return materialization_probe(request)

    device, applet, attributes = _device_and_applet(target)
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", f"{device}/{applet}")

    observed: dict[str, Any] = {"generation": None, "roles": None}

    if home.vault_is_open and (box / pending.DIRECTORY).exists():
        return {
            "requires": [],
            "actions": [],
            "observed": {"pending": str(box / pending.DIRECTORY)},
            "facts": {"exists": None},
            "findings": [
                {
                    "level": "problem",
                    "name": "yubikey-provision-matches",
                    "message": f"{device}.{applet} has pending hardware state; inspect {box / pending.DIRECTORY}; do not guess PINs or retry provisioning",
                }
            ],
        }

    if home.vault_is_open:
        current = generations.current(box)
        observed["generation"] = current.name if current else None
        secret = roles.current(box)
        observed["roles"] = sorted(secret) if secret is not None else None

    exists: bool | None = observed["generation"] is not None
    findings: list[dict[str, str]] = []

    if not home.vault_is_open:
        # A device secret has no public half -- unlike a credential's public/secret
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
    elif exists:
        declared = sorted(attributes.get("pins", {}))
        try:
            _retry_policy(attributes, box, rotation=True)
        except Refused as error:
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
        else:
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
    home: Home, device: str, members: list[str]
) -> tuple[dict[str, str], list[str]]:
    values: dict[str, str] = {}
    missing = []
    for applet in members:
        secret = roles.current(scope.device_secret_artifact(home, device, applet))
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
    return path.is_file() and not path.is_symlink() and path.read_text() == payload


def materialization_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality of a device's materialization: does the file on disk still name."""
    target = request["target"]
    attributes = target["attributes"]
    device = target["name"]
    members = sorted(attributes["members"])
    output = payload_filename(attributes["output"])
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", device)

    observed: dict[str, Any] = {"generation": None, "roles": None}
    merged: dict[str, str] | None = None
    findings: list[dict[str, str]] = []

    if home.vault_is_open:
        current = generations.current(box)
        observed["generation"] = current.name if current else None

        if current is not None:
            path = current.path / output
            if path.is_file():
                merged = roles.read(path)
                observed["roles"] = sorted(merged)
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
        # See the sibling `probe`'s comment: `None`, not `False` -- this file has no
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
        expected, unprovisioned = _materialization_values(home, device, members)

        findings += [
            {
                "level": "problem",
                "message": (
                    f"{device}.{applet} has no device secret yet; "
                    f"{attributes['output']} cannot reflect it"
                ),
                "name": "yubikey-materialization-unprovisioned",
            }
            for applet in unprovisioned
        ]

        if exists and not unprovisioned:
            # Values are compared here, not only role names -- a rotated PIN with the
            if expected != merged:
                findings.append(
                    {
                        "level": "problem",
                        "message": (
                            f"{attributes['output']} does not match its members' "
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
                            f"{attributes['output']} matches its members' current "
                            "device secrets"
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
    output = payload_filename(attributes["output"])
    home = Home(Path(request["home"]["root"]))

    if home.vault_is_open:
        values, missing = _materialization_values(home, device, members)
        promised = set(request.get("promised", []))
        if missing and not {f"{device}.{applet}" for applet in missing} <= promised:
            raise Refused(
                f"{device} cannot be materialized yet: {', '.join(missing)} not provisioned"
            )
        if not promised.intersection(f"{device}.{applet}" for applet in members):
            box = scope.materialization_artifact(home, device)
            if _materialization_current(box, output, _materialization_payload(values)):
                return {"requires": [], "actions": []}

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"merge {len(members)} applet('s) device secret(s) into "
                    f"{attributes['output']}"
                ),
            }
        ],
    }


def materialization_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Materialize the device: merge every declared applet's current device secret into."""
    target = request["target"]
    attributes = target["attributes"]
    output = payload_filename(attributes["output"])
    device = target["name"]
    members = sorted(attributes["members"])
    home = Home(Path(request["home"]["root"]))

    if not home.vault_is_open:
        raise Refused("the vault is closed; a materialization has nowhere to go")

    values, missing = _materialization_values(home, device, members)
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
                "summary": (
                    f"materialized {device} as {minted.name}/{attributes['output']}"
                ),
            }
        ],
    }


def export(request: dict[str, Any]) -> dict[str, Any]:
    """Neither target kind has anything public to emit: a device secret is PIN-like."""
    kind = request["target"]["kind"]
    raise Refused(f"a {kind} target has no public material to export")


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this device's material with cryptid gone, rendered from the artifacts."""
    target = request["target"]

    if target["kind"] == "materializations":
        return materialization_recover(request)

    device, applet, _ = _device_and_applet(target)
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", f"{device}/{applet}")
    current = generations.current(box) if home.vault_is_open else None

    if current is None:
        return {
            "steps": [
                Step(
                    title=f"{device}.{applet}: nothing has been provisioned yet",
                    body=(
                        "This applet is declared but has no device secret on file, so "
                        "there is nothing here to recover."
                    ),
                ).emit()
            ]
        }

    where = Step(
        title=f"{device}.{applet}: where the material is",
        body=(
            f"Every version of this applet's PIN-like values is a directory named "
            f"`<when>@<n>`, ordered by numeric `<n>` with the current generation last, under {box}. It holds `{roles.FILE}`, plain "
            "`role=value` text -- no cryptid tooling needed to read it."
        ),
        commands=(generation_listing(box, "the versions of this file"),),
    )

    read = Step(
        title=f"{device}.{applet}: read what it is",
        body=(
            f"`{roles.FILE}` names every PIN-like value this applet needs, by role -- "
            "`user`/`admin` for OpenPGP, `pin`/`puk`/`management-key` for PIV. `cat` it "
            "as plain data. Never source or eval this file. The commands below select "
            "one literal value without interpreting shell syntax; their output is secret."
        ),
        commands=tuple(
            read_role_command(current.path / roles.FILE, role)
            for role in sorted(roles.current(box) or {})
        ),
    )

    return {"steps": [step.emit() for step in (where, read)]}


def materialization_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use a device's merged file with cryptid gone."""
    target = request["target"]
    attributes = target["attributes"]
    device = target["name"]
    home = Home(Path(request["home"]["root"]))
    box = home.prospective("secret", "yubikey", device)
    current = generations.current(box) if home.vault_is_open else None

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

    output = current.path / attributes["output"]

    where = Step(
        title=f"{device}: where the material is",
        body=(
            f"Every version of this file is a directory named `<when>@<n>`, newest "
            f"last, under {box}. It holds `{attributes['output']}`, one `KEY=value` "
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
    "export": export,
    "recover": recover,
    "proof": proof,
    "proof-plan": lambda _request: {"requires": []},
    "card-present": card_present,
}
