"""`age-encrypt`: sealing arbitrary private material to an age recipient or group."""

import hashlib
import json
from pathlib import Path
from typing import Any

from .. import _plugin_io, artifact, generations
from ..home import Home, payload_filename
from ..manifest import Manifest
from ..manual import Command, Step, generation_listing
from . import landing, terminal, tool
from .constants import IDENTITY, INPUTS, SEALED
from .errors import Refused


def _resolve(schema: dict[str, Any], name: str) -> tuple[str, str]:
    """The `(class, artifact-type)` an arbitrary declared name resolves to."""
    credentials = schema.get("credentials", {})
    credential = artifact.credential_name(name)
    if credential in credentials:
        side = "secret" if name.endswith(".private") else "public"
        return side, credentials[credential]["type"]

    groups = schema.get("groups", {})
    if name in groups:
        return groups[name]["class"], groups[name]["materializedBy"]

    outputs = schema.get("outputs", {})
    if name in outputs:
        return outputs[name]["class"], outputs[name]["type"]

    raise Refused(f"'{name}' is not declared in the schema")


def _prospective(home: Home, schema: dict[str, Any], name: str) -> Path:
    """Where `name`'s generations live, printed rather than gated -- readable with the
    vault shut the same way `home.prospective` always is, so `probe`/`plan` stay touchless."""
    artifact_class, artifact_type = _resolve(schema, name)
    return home.prospective(
        artifact_class, artifact_type, _owner(schema, name, artifact_class)
    )


def _owner(schema: dict[str, Any], name: str, artifact_class: str) -> str:
    credential = artifact.credential_name(name)
    if credential in schema.get("credentials", {}):
        return _plugin_io.credential_artifact_name(
            schema, credential, artifact_class, Refused
        )
    return name


def _current_file(home: Home, schema: dict[str, Any], name: str) -> tuple[Path, str]:
    """The one file `name`'s current generation holds, and the generation's own name."""
    artifact_class, artifact_type = _resolve(schema, name)
    box = home.artifact(
        artifact_class, artifact_type, _owner(schema, name, artifact_class)
    )
    current = generations.current(box)

    if current is None:
        raise Refused(f"'{name}' has not been produced yet; there is nothing to seal")

    attributes = Manifest(schema).resolve(name).attributes
    declared_payload = attributes.get("payload") or attributes.get("output")
    if declared_payload is not None:
        payload_filename(declared_payload)
    return current.primary(declared_payload), current.name


def _recorded(sealed: generations.Generation) -> dict[str, Any] | None:
    """What `apply` last sealed, or `None` if this generation predates recording it."""
    return _plugin_io.read_json_record(sealed.path / INPUTS, Refused, label=INPUTS)


def _current_inputs(
    home: Home, schema: dict[str, Any], config: dict[str, Any]
) -> dict[str, str] | None:
    """The input generations sealing right now would record, or `None` if either input
    does not exist yet to be read."""
    material_box = _prospective(home, schema, config["material"])
    recipients_box = _prospective(home, schema, config["recipients"])

    material = generations.current(material_box)
    recipients = generations.current(recipients_box)

    if material is None or recipients is None:
        return None

    return {
        "material": material.name,
        "recipients": recipients.name,
        "config": json.dumps(config, sort_keys=True),
        "materialIdentity": str(material_box.relative_to(home.root)),
        "recipientsIdentity": str(recipients_box.relative_to(home.root)),
    }


def mechanism_plan(request: dict[str, Any]) -> dict[str, Any]:
    """What sealing would do. Never destructive: sealing overwrites nothing."""
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    schema = request["schema"]
    home = Home(Path(request["home"]["root"]))

    sealed_box = _prospective(home, schema, target["name"])
    current = generations.current(sealed_box)
    wanted = _current_inputs(home, schema, config)
    inputs = (config["material"], config["recipients"])
    promised = set(request.get("promised", []))

    if wanted is None and home.vault_is_open:
        missing = [
            name
            for name in dict.fromkeys(inputs)
            if name not in promised
            and generations.current(_prospective(home, schema, name)) is None
        ]
        if missing:
            return {"deferred": "waiting for " + ", ".join(missing)}

    if (
        current is not None
        and wanted is not None
        and not promised.intersection(inputs)
        and (current.path / SEALED).is_file()
        and _recorded(current) == wanted
    ):
        return {"requires": [], "actions": []}

    return {
        "requires": proof_requirements(request),
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"seal '{config['material']}' to '{config['recipients']}' as "
                    f"{SEALED}, proved by a decrypt-and-compare before it commits"
                ),
            }
        ],
    }


def mechanism_apply(request: dict[str, Any]) -> dict[str, Any]:
    """Seal `material` to `recipients`, prove the blob opens as claimed, then commit."""
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    schema = request["schema"]
    home = Home(Path(request["home"]["root"]))

    sealed_box = _prospective(home, schema, target["name"])
    wanted = _current_inputs(home, schema, config)
    existing = generations.current(sealed_box)

    if (
        existing is not None
        and wanted is not None
        and (existing.path / SEALED).is_file()
        and _recorded(existing) == wanted
    ):
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already seals {wanted['material']}/{wanted['recipients']} as {existing.name}",
        }

    if not home.vault_is_open:
        raise Refused("the vault is closed; sealing cannot prove the new ciphertext")

    material_file, _ = _current_file(home, schema, config["material"])
    recipients_file, _ = _current_file(home, schema, config["recipients"])

    with generations.stage(sealed_box) as staged:
        sealed = staged.path / SEALED

        tool.run(
            ["age", "-R", str(recipients_file), "-o", str(sealed), str(material_file)]
        )

        proved, reason, opened_with = _proof(sealed, home, request)
        if not proved:
            raise Refused(f"sealed blob failed its own proof: {reason}")

        _plugin_io.write_json_record(
            staged.path / INPUTS,
            wanted,
            mode=0o644 if attributes["class"] == "public" else 0o600,
        )
        committed = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"sealed '{config['material']}' to '{config['recipients']}' as "
                    f"{committed.name}/{SEALED}, proved by {opened_with}"
                ),
            }
        ],
        "observed": wanted,
    }


def mechanism_probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality: whether the sealed blob still records the current inputs."""
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    schema = request["schema"]
    home = Home(Path(request["home"]["root"]))

    if attributes["class"] == "secret" and not home.vault_is_open:
        return {
            "requires": [],
            "actions": [],
            "observed": {"generation": None, "recorded": None, "wanted": None},
            "facts": {"exists": None},
            "findings": [],
        }

    current = generations.current(_prospective(home, schema, target["name"]))
    wanted = _current_inputs(home, schema, config)

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "recorded": _recorded(current) if current else None,
        "wanted": wanted,
    }

    findings: list[dict[str, str]] = []
    sealed_present = current is not None and (current.path / SEALED).is_file()

    if current is not None:
        if not sealed_present:
            findings.append(
                {
                    "level": "problem",
                    "message": (
                        f"{current.name} is missing {SEALED}; this needs a plan and an "
                        "apply, and verify will not heal it"
                    ),
                    "name": "age-encrypt-currency",
                }
            )
        elif wanted is None:
            secret_unreadable = not home.vault_is_open and any(
                _resolve(schema, name)[0] == "secret"
                for name in (config["material"], config["recipients"])
            )
            if secret_unreadable:
                findings.append(
                    {
                        "level": "info",
                        "message": (
                            f"the vault is closed, so '{target['name']}' source "
                            "currency was not checked"
                        ),
                        "name": "vault-closed-secret-unread",
                    }
                )
            else:
                findings.append(
                    {
                        "level": "warning",
                        "message": (
                            f"'{target['name']}' is sealed, but '{config['material']}' or "
                            f"'{config['recipients']}' no longer exists to compare against"
                        ),
                        "name": "age-encrypt-currency",
                    }
                )
        elif observed["recorded"] != wanted:
            findings.append(
                {
                    "level": "problem",
                    "message": (
                        f"{current.name} seals stale inputs; this needs a plan and an "
                        "apply, and verify will not heal it"
                    ),
                    "name": "age-encrypt-currency",
                }
            )
        else:
            findings.append(
                {
                    "level": "ok",
                    "message": f"{current.name} seals its current inputs",
                    "name": "age-encrypt-currency",
                }
            )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {"exists": sealed_present},
        "findings": findings,
    }


def _candidates(schema: dict[str, Any], recipients_name: str) -> list[str]:
    """The age-typed credential names among `recipients`' members in declaration order."""
    credentials = schema.get("credentials", {})
    groups = schema.get("groups", {})

    if recipients_name in groups:
        names = [
            artifact.credential_name(member["name"])
            for member in groups[recipients_name]["members"]
        ]
    else:
        names = [recipients_name.removesuffix(".public")]

    return [
        name
        for name in names
        if credentials.get(name, {}).get("type") == "age"
        and credentials[name].get("policy", {}).get("maxExposure") != "host-resident"
    ]


def _proof_candidates(
    request: dict[str, Any],
) -> tuple[list[str], dict[str, Any] | None]:
    """Prefer software identities; otherwise use one declared card without retries.

    Planning and proof use the same choice. Never fall back to an unbudgeted PIN or
    touch if software proof fails.
    """
    schema = request["schema"]
    names = _candidates(schema, request["target"]["attributes"]["config"]["recipients"])
    origins = {name: artifact.generated_landing(schema, name) for name in names}
    software = [name for name, origin in origins.items() if origin is None]
    if software or not origins:
        return software, None

    name, origin = next(iter(origins.items()))
    scoped = landing.check_landing_scope(
        {"name": origin, "attributes": schema["landings"][origin]}, schema
    )
    return [name], scoped


def proof_requirements(request: dict[str, Any]) -> list[Any]:
    _, scoped = _proof_candidates(request)
    return ["vault-unlocked"] if scoped is None else landing.proof_requirements(scoped)


def _proof(sealed: Path, home: Home, request: dict[str, Any]) -> tuple[bool, str, str]:
    """Decrypt the ciphertext with a planned recipient and compare it to the material."""
    schema = request["schema"]
    config = request["target"]["attributes"]["config"]
    candidates, scoped = _proof_candidates(request)

    if not candidates:
        return (
            False,
            "'recipients' names no age credential this plugin can decrypt with",
            "",
        )

    try:
        material_file, _ = _current_file(home, schema, config["material"])
        expected = material_file.read_bytes()
    except Refused as error:
        return False, str(error), ""

    for name in candidates:
        owner = _plugin_io.credential_artifact_name(schema, name, "secret", Refused)
        identity_box = home.artifact("secret", "age", owner)
        identity = generations.current(identity_box)

        if identity is None or not (identity.path / IDENTITY).is_file():
            continue

        identity_file = identity.path / IDENTITY
        try:
            if scoped is not None:
                pin = (
                    None
                    if scoped["pin_policy"] == "never"
                    else landing.read_secret(request, scoped["device"], "pin")
                )
                plaintext = terminal.decrypt(
                    str(identity_file), sealed.read_bytes(), pin, scoped["serial"]
                )
            else:
                plaintext = tool.run(
                    ["age", "-d", "-i", str(identity_file), "-o", "-", str(sealed)]
                )
        except Refused as error:
            if scoped is not None:
                return False, f"'{name}' could not decrypt: {error}", ""
            continue

        if plaintext == expected:
            return True, "decrypted and compared", name

    return False, "no candidate recipient's identity decrypted this blob", ""


def mechanism_proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove the sealed blob by decrypt-and-compare, cheapest openable recipient first,
    naming which one opened it."""
    target = request["target"]
    schema = request["schema"]
    home = Home(Path(request["home"]["root"]))

    current = generations.current(_prospective(home, schema, target["name"]))

    if current is None or not (current.path / SEALED).is_file():
        return {
            "result": "failed",
            "reason": f"'{target['name']}' has not been sealed yet; there is nothing to prove",
        }

    proved, reason, opened_with = _proof(current.path / SEALED, home, request)

    if proved:
        return {"result": "proved", "reason": f"{reason}, opened with '{opened_with}'"}

    return {"result": "failed", "reason": reason}


def mechanism_export(request: dict[str, Any]) -> dict[str, Any]:
    """The recipient set's declared name and the sealed material's own fingerprint.

    The fingerprint identifies *which* material is behind the seal without handing the
    material itself back out -- `material` is always `secret`-class, so this needs the
    vault open the same way `_current_file` always does for one.
    """
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    schema = request["schema"]
    home = Home(Path(request["home"]["root"]))

    material_file, material_generation = _current_file(home, schema, config["material"])
    sealed_box = _prospective(home, schema, target["name"])
    current = generations.current(sealed_box)
    if current is None or not (current.path / SEALED).is_file():
        raise Refused(
            f"'{target['name']}' has not been sealed yet; there is nothing to export"
        )

    wanted = _current_inputs(home, schema, config)
    if wanted is None or _recorded(current) != wanted:
        raise Refused(
            f"'{target['name']}' does not seal the current inputs; apply it before exporting"
        )

    with material_file.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": f"exported the recipient set and {config['material']}'s fingerprint",
            }
        ],
        "recipients": config["recipients"],
        "material": config["material"],
        "generation": material_generation,
        "fingerprint": digest,
    }


def mechanism_recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to open this blob with cryptid gone. Nothing here names cryptid or any verb."""
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    schema = request["schema"]
    home = Home(Path(request["home"]["root"]))
    name = target["name"]

    box = _prospective(home, schema, name)
    if attributes["class"] == "secret" and not home.vault_is_open:
        return {
            "steps": [
                Step(
                    title=f"{name}: vault is closed",
                    body=(
                        f"This output is secret-class, so its generations under {box} "
                        "only exist while the vault container is open."
                    ),
                ).emit()
            ]
        }

    current = generations.current(box)

    if current is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: nothing has been sealed yet",
                    body="This output is declared but has never been sealed, so there is nothing here to recover.",
                ).emit()
            ]
        }

    where = Step(
        title=f"{name}: where the sealed blob is",
        body=(
            f"Every version is a directory named `<when>@<n>`, ordered by numeric `<n>` with the current generation last, under {box}. "
            f"`{SEALED}` is the ciphertext -- age's own format, with an ASCII header "
            f"listing each recipient stanza followed by the encrypted binary payload. "
            f"`{INPUTS}` records which generations of '{config['material']}' and "
            f"'{config['recipients']}' it was sealed from and carries no material of its own."
        ),
        commands=(generation_listing(box, "the versions of this blob"),),
    )

    use = Step(
        title=f"{name}: open it",
        body=(
            "Decrypt with any recipient's own identity -- a Bech32 line beginning "
            "`AGE-SECRET-KEY-1…`, `AGE-SECRET-KEY-PQ-1…`, or `AGE-PLUGIN-YUBIKEY-1…` -- "
            "or an SSH private key file, whichever kind of recipient this was sealed to. "
            f"The plaintext is whatever '{config['material']}' was: consult that "
            "credential's own recovery for what to do with it once decrypted -- age "
            "never inspects its own payload."
        ),
        commands=(
            Command(
                (
                    "age",
                    "-d",
                    "-i",
                    "IDENTITY",
                    "-o",
                    "PLAINTEXT",
                    str(current.path / SEALED),
                ),
                "decrypt the sealed blob",
            ),
        ),
    )

    return {"steps": [step.emit() for step in (where, use)]}
