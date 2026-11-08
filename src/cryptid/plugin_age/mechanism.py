"""`age-encrypt`: sealing arbitrary private material to an age."""

import hashlib
import json
from pathlib import Path
from typing import Any

from .. import artifact, generations
from ..home import Home
from ..manifest import Manifest
from ..manual import Command, Step, generation_listing
from . import tool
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
        return artifact.credential_artifact_name(schema, credential, artifact_class)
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
    return current.primary(
        attributes.get("payload") or attributes.get("output")
    ), current.name


def _recorded(sealed: generations.Generation) -> dict[str, Any] | None:
    """What `apply` last sealed, or `None` if this generation predates recording it."""
    record = sealed.path / INPUTS

    if not record.is_file():
        return None

    try:
        return json.loads(record.read_text())
    except json.JSONDecodeError:
        return None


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

    if (
        current is not None
        and wanted is not None
        and (current.path / SEALED).is_file()
        and _recorded(current) == wanted
    ):
        return {"requires": [], "actions": []}

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "generative",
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

    if not home.vault_is_open:
        raise Refused("the vault is closed; sealing has nothing to write into")

    material_file, _ = _current_file(home, schema, config["material"])
    recipients_file, _ = _current_file(home, schema, config["recipients"])
    wanted = _current_inputs(home, schema, config)

    sealed_box = home.artifact(attributes["class"], target["type"], target["name"])
    existing = generations.current(sealed_box)

    if (
        existing is not None
        and (existing.path / SEALED).is_file()
        and _recorded(existing) == wanted
    ):
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already seals {wanted['material']}/{wanted['recipients']} as {existing.name}",
        }

    with generations.stage(sealed_box) as staged:
        sealed = staged.path / SEALED

        tool.run(
            ["age", "-R", str(recipients_file), "-o", str(sealed), str(material_file)]
        )

        proved, reason, opened_with = _proof(sealed, home, schema, config)
        if not proved:
            raise Refused(f"sealed blob failed its own proof: {reason}")

        (staged.path / INPUTS).write_text(json.dumps(wanted))
        committed = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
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

    current = generations.current(_prospective(home, schema, target["name"]))
    wanted = _current_inputs(home, schema, config)

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "recorded": _recorded(current) if current else None,
        "wanted": wanted,
    }

    findings: list[dict[str, str]] = []

    if current is not None:
        if wanted is None:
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
        elif not (current.path / SEALED).is_file() or observed["recorded"] != wanted:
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
        "facts": {"exists": current is not None and (current.path / SEALED).is_file()},
        "findings": findings,
    }


def _candidates(schema: dict[str, Any], recipients_name: str) -> list[str]:
    """The age-typed names among `recipients`' members, in declaration order -- the only."""
    credentials = schema.get("credentials", {})
    groups = schema.get("groups", {})

    if recipients_name in groups:
        names = [
            artifact.credential_name(member["name"])
            for member in groups[recipients_name]["members"]
        ]
    elif recipients_name.endswith(".public"):
        names = [artifact.credential_name(recipients_name)]
    else:
        names = []

    return [name for name in names if credentials.get(name, {}).get("type") == "age"]


def _proof(
    sealed: Path, home: Home, schema: dict[str, Any], config: dict[str, Any]
) -> tuple[bool, str, str]:
    """Decrypt `sealed` with the cheapest openable candidate, compare against `material`.

    Try vault-minted identities before card-generated ones to avoid an unnecessary
    touch. Policy does not tell us which one was minted where.
    """
    candidates = sorted(
        _candidates(schema, config["recipients"]),
        key=lambda name: artifact.generated_landing(schema, name) is not None,
    )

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
        owner = artifact.credential_artifact_name(schema, name, "secret")
        identity_box = home.artifact("secret", "age", owner)
        identity = generations.current(identity_box)

        if identity is None or not (identity.path / IDENTITY).is_file():
            continue

        try:
            plaintext = tool.run(
                [
                    "age",
                    "-d",
                    "-i",
                    str(identity.path / IDENTITY),
                    "-o",
                    "-",
                    str(sealed),
                ]
            )
        except Refused:
            continue

        if plaintext == expected:
            return True, "decrypted and compared", name

    return False, "no candidate recipient's identity decrypted this blob", ""


def mechanism_proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove the sealed blob by decrypt-and-compare, cheapest openable recipient first,
    naming which one opened it."""
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    schema = request["schema"]
    home = Home(Path(request["home"]["root"]))

    current = generations.current(_prospective(home, schema, target["name"]))

    if current is None or not (current.path / SEALED).is_file():
        return {
            "result": "failed",
            "reason": f"'{target['name']}' has not been sealed yet; there is nothing to prove",
        }

    proved, reason, opened_with = _proof(current.path / SEALED, home, schema, config)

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
        "fingerprint": hashlib.sha256(material_file.read_bytes()).hexdigest(),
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
            f"`{SEALED}` is the ciphertext -- age's own binary format, one recipient "
            f"stanza per line of preamble. `{INPUTS}` records which generations of "
            "'{material}' and '{recipients}' it was sealed from and carries no material "
            "of its own.".format(**config)
        ),
        commands=(generation_listing(box, "the versions of this blob"),),
    )

    use = Step(
        title=f"{name}: open it",
        body=(
            "Decrypt with any recipient's own identity -- a Bech32 line beginning "
            "`AGE-SECRET-KEY-1…` -- or an SSH private key file, whichever kind of "
            "recipient this was sealed to. The plaintext is whatever '{material}' was: "
            "consult that credential's own recovery for what to do with it once "
            "decrypted -- age never inspects its own payload.".format(**config)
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
