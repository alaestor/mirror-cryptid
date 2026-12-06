"""`pgp-revoke`: pre-generating a certification primary's revocation."""

import json
import shutil
from pathlib import Path
from typing import Any

from .. import artifact, generations
from ..home import Home
from ..manual import Command, Step, generation_listing
from . import outputs, tool
from .constants import INPUTS, PURPOSE, REVOCATION, REVOKE_MESSAGE, REVOKE_REASON
from .errors import Refused

FINDING = "pgp-revoke-currency"


def _check_material(request: dict[str, Any], config: dict[str, Any]) -> None:
    material = config["material"]
    name = artifact.credential_name(material)
    credential = request["schema"].get("credentials", {}).get(name)
    if credential is None:
        raise Refused(f"'{material}' is not a declared credential")
    if credential.get("purpose") != PURPOSE:
        raise Refused(
            f"'{material}' is a {credential.get('purpose')} credential; "
            f"only a {PURPOSE} primary can be revoked with pgp-revoke"
        )


def _wanted(
    home: Home, config: dict[str, Any], *, material_generation: str | None = None
) -> dict[str, str] | None:
    """The input generation revoking right now would record, or `None` if the credential
    it names has never been minted."""
    material = (
        material_generation
        if material_generation is not None
        else outputs.current_secret_generation(home, config["material"])
    )

    if material is None:
        return None

    return {"material": material, "config": json.dumps(config, sort_keys=True)}


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What revoking would do. Never destructive: a fresh certificate does not touch the
    key it revokes, it only adds a generation when its input has moved on from the one
    already revoked."""
    target = request["target"]
    config = target["attributes"]["config"]
    home = outputs.home_of(request)
    _check_material(request, config)

    current = generations.current(outputs.box(home, target))
    wanted = _wanted(home, config)

    if (
        current is not None
        and wanted is not None
        and not artifact.promised_side(
            request.get("promised", []), config["material"], "private"
        )
        and (current.path / REVOCATION).is_file()
        and outputs.recorded(current) == wanted
    ):
        return {"requires": [], "actions": []}

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"revoke '{config['material']}' as {REVOCATION}, proved by "
                    "checking its identity and validated revocation in an isolated public keyring"
                ),
            }
        ],
    }


def command(tool_home: Path, key: Path, revoked: Path) -> list[str]:
    return tool.invocation(
        tool_home,
        "key",
        "revoke",
        "--cert-file",
        str(key),
        "--reason",
        REVOKE_REASON,
        "--message",
        REVOKE_MESSAGE,
        "--output",
        str(revoked),
    )


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Revoke `material`'s current secret key, validate and prove in private scratch,
    then copy into staging and commit."""
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    home = outputs.home_of(request)
    _check_material(request, config)

    if not home.vault_is_open:
        raise Refused("the vault is closed; revoking has nothing to read the key from")

    key, material_generation = outputs.current_secret_key(
        home, config["material"], "there is nothing to revoke"
    )
    wanted = _wanted(home, config, material_generation=material_generation)
    assert wanted is not None

    revoked_box = home.artifact(attributes["class"], target["type"], target["name"])
    existing = generations.current(revoked_box)

    if (
        existing is not None
        and (existing.path / REVOCATION).is_file()
        and outputs.recorded(existing) == wanted
    ):
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already revokes {wanted['material']} as {existing.name}",
        }

    with tool.sq_home(parent=home.private, prefix="cryptid-revoke.") as (
        scratch,
        tool_home,
    ):
        candidate = scratch / REVOCATION
        tool.run(command(tool_home, key, candidate))
        outputs.validate_public_packets(
            tool_home,
            candidate,
            kind="revocation certificate",
            required_packets=("Signature Packet",),
        )

        proved, reason, fingerprint = _proof(candidate, home, config)
        if not proved:
            raise Refused(f"revocation certificate failed its own proof: {reason}")

        with generations.stage(revoked_box) as staged:
            shutil.copyfile(candidate, staged.path / REVOCATION)
            outputs.write_recorded(staged.path, wanted)
            committed = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"revoked '{config['material']}' as {committed.name}/{REVOCATION}, "
                    f"proved against fingerprint {fingerprint}"
                ),
            }
        ],
        "observed": wanted,
    }


def probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality: whether the revocation certificate still names the current input."""
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    home = outputs.home_of(request)
    _check_material(request, config)

    if attributes["class"] == "secret" and not home.vault_is_open:
        return {
            "requires": [],
            "actions": [],
            "observed": {"generation": None, "recorded": None, "wanted": None},
            "facts": {"exists": None},
            "findings": [],
        }

    current = generations.current(outputs.box(home, target))
    wanted = _wanted(home, config)

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "recorded": outputs.recorded(current) if current else None,
        "wanted": wanted,
    }

    findings: list[dict[str, str]] = []

    if current is not None:
        if wanted is None and not home.vault_is_open:
            findings.append(
                {
                    "level": "info",
                    "message": (
                        f"'{target['name']}' holds {current.name}; the vault is closed, "
                        f"so currency against '{config['material']}' was not checked"
                    ),
                    "name": "vault-closed-secret-unread",
                }
            )
        elif wanted is None:
            findings.append(
                {
                    "level": "warning",
                    "message": (
                        f"'{target['name']}' holds a revocation certificate, but "
                        f"'{config['material']}' no longer exists to compare against"
                    ),
                    "name": FINDING,
                }
            )
        elif (
            not (current.path / REVOCATION).is_file() or observed["recorded"] != wanted
        ):
            findings.append(
                {
                    "level": "problem",
                    "message": (
                        f"{current.name} revokes a stale key; this needs a plan and an "
                        "apply, and verify will not heal it"
                    ),
                    "name": FINDING,
                }
            )
        else:
            findings.append(
                {
                    "level": "ok",
                    "message": f"{current.name} revokes the current key",
                    "name": FINDING,
                }
            )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {
            "exists": current is not None and (current.path / REVOCATION).is_file()
        },
        "findings": findings,
    }


def _proof(revoked: Path, home: Home, config: dict[str, Any]) -> tuple[bool, str, str]:
    """Require both the intended identity and a consumer-validated primary revocation."""
    try:
        certificate = outputs.current_certificate(
            home, config["material"], "there is nothing to compare against"
        )
        material = outputs.inspect(certificate)
        observed = outputs.inspect(revoked)
    except Refused as error:
        return False, str(error), ""

    if not material.get("fingerprint") or observed.get("fingerprint") != material.get(
        "fingerprint"
    ):
        return (
            False,
            (
                f"the certificate's fingerprint ({observed.get('fingerprint')}) does not "
                f"match '{config['material']}' ({material.get('fingerprint')})"
            ),
            "",
        )

    fingerprint = material["fingerprint"]
    try:
        with tool.sq_home(prefix="cryptid-revoke.") as (work, sq_work):
            gpg_home = work / "gpg"
            gpg_home.mkdir(mode=0o700)
            # The cert store exports public packets only. A bare revocation needs
            # the original certificate's bindings before a consumer can import it.
            for index, source in enumerate((certificate, revoked)):
                tool.sq(sq_work, "cert", "import", str(source))
                public = work / f"public-{index}.pgp"
                tool.sq(
                    sq_work,
                    "cert",
                    "export",
                    "--cert",
                    fingerprint,
                    "--output",
                    str(public),
                )
                tool.gpg(gpg_home, "--import", str(public))
                if index == 0:
                    baseline = tool.gpg(
                        gpg_home, "--with-colons", "--list-keys", fingerprint
                    )
                    if _is_revoked(baseline, fingerprint):
                        return (
                            False,
                            "the reference certificate is already revoked; cannot attribute revocation to the candidate",
                            fingerprint,
                        )
            listed = tool.gpg(gpg_home, "--with-colons", "--list-keys", fingerprint)
    except Refused as error:
        return False, f"revocation consumer check failed: {error}", fingerprint

    if _is_revoked(listed, fingerprint):
        return True, "GnuPG validates the intended primary key as revoked", fingerprint
    return (
        False,
        "the candidate does not contain a validated revocation of the intended primary key",
        fingerprint,
    )


def _is_revoked(listed: str, fingerprint: str) -> bool:
    validity = None
    for line in listed.splitlines():
        fields = line.split(":")
        if fields[0] == "pub":
            validity = fields[1]
        elif fields[0] == "sub":
            validity = None
        elif fields[0] == "fpr" and len(fields) > 9 and fields[9] == fingerprint:
            return validity == "r"
    return False


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove that a public consumer validates the intended primary key as revoked."""
    target = request["target"]
    config = target["attributes"]["config"]
    home = outputs.home_of(request)

    current = generations.current(outputs.box(home, target))

    if current is None or not (current.path / REVOCATION).is_file():
        return {
            "result": "failed",
            "reason": f"'{target['name']}' has no revocation certificate yet; there is nothing to prove",
        }

    proved, reason, fingerprint = _proof(current.path / REVOCATION, home, config)

    if proved:
        return {"result": "proved", "reason": f"{reason}, for {fingerprint}"}

    return {"result": "failed", "reason": reason}


def export(request: dict[str, Any]) -> dict[str, Any]:
    """The credential's declared name and its certificate's own fingerprint -- never the
    revocation certificate's bytes."""
    target = request["target"]
    config = target["attributes"]["config"]
    home = outputs.home_of(request)

    current = generations.current(outputs.box(home, target))
    if current is None or not (current.path / REVOCATION).is_file():
        raise Refused(f"'{target['name']}' has no revocation certificate to export")

    certificate = outputs.current_certificate(
        home, config["material"], "there is nothing to compare against"
    )
    material = outputs.inspect(certificate)

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": f"exported '{config['material']}'s declared name and fingerprint",
            }
        ],
        "material": config["material"],
        "fingerprint": material.get("fingerprint"),
    }


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use this revocation certificate with cryptid gone."""
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    home = outputs.home_of(request)
    name = target["name"]

    box = outputs.box(home, target)
    current = generations.current(box)

    if current is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: no revocation certificate has been generated yet",
                    body=(
                        "This output is declared but has never been generated, so there "
                        "is nothing here to recover."
                    ),
                ).emit()
            ]
        }

    storage_note = (
        "stored inside the vault container because this output is `secret`-class, "
        "so open the vault first before reading it."
        if attributes["class"] == "secret"
        else "plain and never encrypted."
    )

    where = Step(
        title=f"{name}: where the revocation certificate is",
        body=(
            f"Every version is a directory named `<when>@<n>`, ordered by numeric `<n>` with the current generation last, under {box}. "
            f"`{REVOCATION}` is the certificate itself -- a standard OpenPGP revocation "
            f"signature, {storage_note} `{INPUTS}` records which generation "
            f"of '{config['material']}' it revokes and carries no secret material of its "
            "own."
        ),
        commands=(generation_listing(box, "the versions of this certificate"),),
    )

    public_cert_hint = ""
    public_cert_commands: list[Command] = []
    try:
        public_cert = outputs.current_certificate(
            home, config["material"], "reference certificate"
        )
        public_cert_commands.append(
            Command(
                ("gpg", "--import", str(public_cert)),
                "import the public certificate first so GnuPG can attach the revocation",
            )
        )
    except Refused:
        public_cert_hint = (
            f" Ensure '{config['material']}'s public certificate is already imported in "
            "GnuPG before importing this revocation signature."
        )

    public_note = (
        "It lives inside the vault container because this output is `secret`-class."
        if attributes["class"] == "secret"
        else (
            "It needs neither the secret key nor the container: anyone holding this file "
            "can revoke, which is the trade a `public`-class declaration makes."
        )
    )

    use = Step(
        title=f"{name}: revoke '{config['material']}' with it",
        body=(
            "Importing the public certificate and this revocation signature, then "
            "publishing the merged result, retires the key it names permanently -- there "
            f"is no undo, and OpenPGP revocation is monotonic. {public_note}"
            f"{public_cert_hint}"
        ),
        commands=(
            *public_cert_commands,
            Command(
                ("gpg", "--import", str(current.path / REVOCATION)),
                "revoke it, irreversibly",
            ),
        ),
    )

    return {"steps": [step.emit() for step in (where, use)]}
