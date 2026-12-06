"""`pgp-certify`: one certification primary vouching for another's user IDs.

`certifiedBy` binds a subkey to its own primary. This is the other relation -- a primary
making a public statement about a *separate* primary's user ID, which is what makes a
delegated signing identity verifiable offline rather than merely asserted.
"""

import json
import shutil
from pathlib import Path
from typing import Any

from .. import artifact, generations
from ..home import Home
from ..manual import Command, Step, generation_listing
from . import outputs, tool
from .constants import CERTIFICATION, INPUTS, PURPOSE
from .errors import Refused

FINDING = "pgp-certify-currency"


def _declared(request: dict[str, Any], name: str) -> dict[str, Any]:
    credential = (
        request["schema"].get("credentials", {}).get(artifact.credential_name(name))
    )

    if credential is None:
        raise Refused(f"'{name}' is not a declared credential")

    return credential


def _userids(request: dict[str, Any], config: dict[str, Any]) -> list[str]:
    """The user IDs this certification would bind, with every refusal this mechanism owns
    made before anything is minted."""
    material, certifier = config["material"], config["certifier"]

    if artifact.credential_name(material) == artifact.credential_name(certifier):
        raise Refused(
            f"'{material}' is both the material and the certifier; a certificate "
            "certifying its own user ID states nothing a self-signature does not"
        )

    declared_certifier = _declared(request, certifier)

    if declared_certifier["purpose"] != PURPOSE:
        raise Refused(
            f"certifier '{certifier}' is a {declared_certifier['purpose']} credential; "
            f"only a {PURPOSE} primary can make a certification"
        )

    declared_material = _declared(request, material)
    certified_by = declared_material.get("config", {}).get("certifiedBy")

    if certified_by:
        raise Refused(
            f"'{material}' is a subkey certified by '{certified_by}'; a third-party "
            "certification binds a user ID on a primary, and a subkey wears the "
            "identities its own primary already carries"
        )

    userids = declared_material.get("config", {}).get("userids") or []

    if not userids:
        raise Refused(
            f"'{material}' declares no user IDs, so there is no binding to certify"
        )

    return userids


def _wanted(
    home: Home,
    config: dict[str, Any],
    userids: list[str],
    schema: dict[str, Any],
    *,
    certifier_generation: str | None = None,
) -> dict[str, str] | None:
    """The input generations certifying right now would record, or `None` while either
    side has yet to be minted."""
    material = outputs.current_public_generation(
        home, config["material"], schema=schema
    )
    certifier = (
        certifier_generation
        if certifier_generation is not None
        else outputs.current_secret_generation(home, config["certifier"])
    )

    if material is None or certifier is None:
        return None

    return {
        "material": material,
        "certifier": certifier,
        "config": json.dumps({**config, "userids": userids}, sort_keys=True),
    }


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What certifying would do. Never destructive: a certification only ever adds a
    signature to a copy of the material's certificate."""
    target = request["target"]
    config = target["attributes"]["config"]
    home = outputs.home_of(request)

    userids = _userids(request, config)

    current = generations.current(outputs.box(home, target))
    wanted = _wanted(home, config, userids, request["schema"])
    promised = request.get("promised", [])

    if (
        current is not None
        and wanted is not None
        and not artifact.promised_side(promised, config["material"], "public")
        and not artifact.promised_side(promised, config["certifier"], "private")
        and (current.path / CERTIFICATION).is_file()
        and outputs.recorded(current) == wanted
    ):
        return {"requires": [], "actions": []}

    return {
        "requires": ["vault-unlocked"],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"certify {', '.join(repr(userid) for userid in userids)} on "
                    f"'{config['material']}' with '{config['certifier']}' as "
                    f"{CERTIFICATION}, proved by authenticating the binding against the "
                    "certifier before it commits"
                ),
            }
        ],
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Vouch for `material`'s declared user IDs with `certifier`'s key, validate and prove
    the binding in private scratch, then copy to staging and commit."""
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    home = outputs.home_of(request)

    userids = _userids(request, config)

    if not home.vault_is_open:
        raise Refused(
            "the vault is closed; certifying has nothing to read the certifier's key from"
        )

    certifier_key, certifier_generation = outputs.current_secret_key(
        home, config["certifier"], "there is nothing to certify with"
    )
    material_certificate = outputs.current_certificate(
        home,
        config["material"],
        "there is nothing to certify",
        schema=request["schema"],
    )
    wanted = _wanted(
        home,
        config,
        userids,
        request["schema"],
        certifier_generation=certifier_generation,
    )
    assert wanted is not None

    certified_box = home.artifact(attributes["class"], target["type"], target["name"])
    existing = generations.current(certified_box)

    if (
        existing is not None
        and (existing.path / CERTIFICATION).is_file()
        and outputs.recorded(existing) == wanted
    ):
        return {
            "requires": [],
            "actions": [],
            "summary": (
                f"{target['name']} already certifies {wanted['material']} as "
                f"{existing.name}"
            ),
        }

    with tool.sq_home(parent=home.private) as (scratch, tool_home):
        candidate = scratch / CERTIFICATION

        tool.run(
            tool.invocation(
                tool_home,
                "pki",
                "vouch",
                "add",
                f"--certifier-file={certifier_key}",
                f"--cert-file={material_certificate}",
                *(f"--userid={userid}" for userid in userids),
                f"--output={candidate}",
            )
        )

        outputs.validate_public_packets(tool_home, candidate, kind="certification")

        proved, reason, fingerprint = _proof(candidate, home, request, config)
        if not proved:
            raise Refused(f"the certification failed its own proof: {reason}")

        with generations.stage(certified_box) as staged:
            shutil.copyfile(candidate, staged.path / CERTIFICATION)
            outputs.write_recorded(staged.path, wanted)
            committed = staged.commit()

    return {
        "requires": [],
        "actions": [
            {
                "kind": "generative",
                "summary": (
                    f"certified {len(userids)} user ID(s) on '{config['material']}' as "
                    f"{committed.name}/{CERTIFICATION}, proved against certifier "
                    f"fingerprint {fingerprint}"
                ),
            }
        ],
        "observed": wanted,
    }


def probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality: whether the certification still names the current inputs."""
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    home = outputs.home_of(request)

    userids = _userids(request, config)

    if attributes["class"] == "secret" and not home.vault_is_open:
        return {
            "requires": [],
            "actions": [],
            "observed": {"generation": None, "recorded": None, "wanted": None},
            "facts": {"exists": None},
            "findings": [],
        }

    current = generations.current(outputs.box(home, target))
    wanted = _wanted(home, config, userids, request["schema"])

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
                        f"so currency against '{config['certifier']}' was not checked"
                    ),
                    "name": "vault-closed-secret-unread",
                }
            )
        elif wanted is None:
            findings.append(
                {
                    "level": "warning",
                    "message": (
                        f"'{target['name']}' holds a certification, but "
                        f"'{config['material']}' or '{config['certifier']}' no longer "
                        "exists to compare against"
                    ),
                    "name": FINDING,
                }
            )
        elif (
            not (current.path / CERTIFICATION).is_file()
            or observed["recorded"] != wanted
        ):
            findings.append(
                {
                    "level": "problem",
                    "message": (
                        f"{current.name} certifies a stale certificate, or was made by a "
                        "rotated certifier; this needs a plan and an apply, and verify "
                        "will not heal it"
                    ),
                    "name": FINDING,
                }
            )
        else:
            findings.append(
                {
                    "level": "ok",
                    "message": f"{current.name} certifies the current certificate",
                    "name": FINDING,
                }
            )

    return {
        "requires": [],
        "actions": [],
        "observed": observed,
        "facts": {
            "exists": current is not None and (current.path / CERTIFICATION).is_file()
        },
        "findings": findings,
    }


def _proof(
    certification: Path, home: Home, request: dict[str, Any], config: dict[str, Any]
) -> tuple[bool, str, str]:
    """Read the certification back and confirm it binds the expected user IDs to the
    expected certifier.

    Touchless: the certifier's certificate and the certification are both public.
    """
    try:
        userids = _userids(request, config)
        certifier_certificate = outputs.current_certificate(
            home,
            config["certifier"],
            "there is nothing to prove the certification against",
        )
        material_certificate = outputs.current_certificate(
            home,
            config["material"],
            "there is nothing to prove the certification against",
            schema=request["schema"],
        )
        certifier = outputs.inspect(certifier_certificate)
        material = outputs.inspect(material_certificate)
        observed = outputs.inspect(certification)
    except Refused as error:
        return False, str(error), ""

    certifier_fpr = certifier.get("fingerprint")
    material_fpr = material.get("fingerprint")
    if not certifier_fpr or not material_fpr:
        return False, "could not read primary fingerprints to verify certification", ""

    if observed.get("fingerprint") != material_fpr:
        return (
            False,
            (
                f"the certification's fingerprint ({observed.get('fingerprint')}) does "
                f"not match '{config['material']}' ({material_fpr})"
            ),
            "",
        )

    with tool.sq_home() as (work, tool_home):
        keyring = work / "keyring.pgp"
        keyring.write_bytes(
            b"\n".join((certifier_certificate.read_bytes(), certification.read_bytes()))
        )

        for userid in userids:
            try:
                tool.run(
                    tool.invocation(
                        tool_home,
                        "--keyring",
                        str(keyring),
                        "--trust-root",
                        certifier_fpr,
                        "pki",
                        "authenticate",
                        "--cert",
                        material_fpr,
                        f"--userid={userid}",
                    )
                )
            except Refused:
                return (
                    False,
                    (
                        f"'{userid}' is not authenticated for "
                        f"'{config['material']}' by '{config['certifier']}'"
                    ),
                    "",
                )

    return (
        True,
        f"{len(userids)} user ID(s) authenticate under the certifier",
        certifier_fpr,
    )


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove the certification by authenticating its binding under the certifier."""
    target = request["target"]
    config = target["attributes"]["config"]
    home = outputs.home_of(request)

    current = generations.current(outputs.box(home, target))

    if current is None or not (current.path / CERTIFICATION).is_file():
        return {
            "result": "failed",
            "reason": (
                f"'{target['name']}' has not certified anything yet; there is nothing "
                "to prove"
            ),
        }

    proved, reason, fingerprint = _proof(
        current.path / CERTIFICATION, home, request, config
    )

    if proved:
        return {"result": "proved", "reason": f"{reason}, for {fingerprint}"}

    return {"result": "failed", "reason": reason}


def export(request: dict[str, Any]) -> dict[str, Any]:
    """Emit the certification itself."""
    target = request["target"]
    config = target["attributes"]["config"]
    home = outputs.home_of(request)

    current = generations.current(outputs.box(home, target))

    if current is None or not (current.path / CERTIFICATION).is_file():
        raise Refused(f"'{target['name']}' has no certification to export")

    certification = current.path / CERTIFICATION

    return {
        "requires": [],
        "actions": [
            {
                "kind": "derived",
                "summary": (
                    f"exported {CERTIFICATION} from {current.name}, certifying "
                    f"'{config['material']}' under '{config['certifier']}'"
                ),
            }
        ],
        "material": config["material"],
        "certifier": config["certifier"],
        "generation": current.name,
        "path": str(certification),
        "certificate": certification.read_text(),
    }


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use and verify this certification with cryptid gone."""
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
                    title=f"{name}: nothing has been certified yet",
                    body=(
                        "This output is declared but has never been certified, so there "
                        "is nothing here to recover."
                    ),
                ).emit()
            ]
        }

    storage_note = (
        "stored inside the vault container because this output is `secret`-class, "
        "so open the vault first to read it."
        if attributes["class"] == "secret"
        else "public, never encrypted, and safe to hand anyone."
    )

    where = Step(
        title=f"{name}: where the certification is",
        body=(
            f"Every version is a directory named `<when>@<n>`, ordered by numeric `<n>` with the current generation last, under {box}. "
            f"`{CERTIFICATION}` is '{config['material']}'s own certificate with a "
            f"third-party signature from '{config['certifier']}' added to it -- {storage_note} "
            f"`{INPUTS}` records which generation of each side it was made from and "
            "carries no secret material."
        ),
        commands=(generation_listing(box, "the versions of this certification"),),
    )

    read = Step(
        title=f"{name}: read the statement it makes",
        body=(
            "The certification is a signature over a user ID, so it appears under that "
            "user ID rather than as a file of its own."
        ),
        commands=(
            Command(
                (
                    "sq",
                    "inspect",
                    "--certifications",
                    str(current.path / CERTIFICATION),
                ),
                "the certifications on the certificate",
            ),
        ),
    )

    use = Step(
        title=f"{name}: publish it, so the delegation is verifiable",
        body=(
            "A certification is only useful where a verifier can find it. Publishing it "
            "lets anyone holding the certifier's certificate confirm the link without "
            "trusting any one forge's key registry -- which is what makes revoking the "
            "certified identity meaningful rather than administrative."
        ),
        commands=(
            Command(
                ("gpg", "--import", str(current.path / CERTIFICATION)),
                "into GnuPG, merging the signature onto the certificate",
            ),
        ),
    )

    return {"steps": [step.emit() for step in (where, read, use)]}
