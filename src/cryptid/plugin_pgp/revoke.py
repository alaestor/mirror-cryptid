"""`pgp-revoke`: pre-generating a certification primary's revocation."""

import json
from pathlib import Path
from typing import Any

from .. import generations
from ..home import Home
from ..manual import Command, Step
from . import outputs, tool
from .constants import INPUTS, REVOCATION, REVOKE_MESSAGE, REVOKE_REASON
from .errors import Refused

FINDING = "pgp-revoke-currency"


def _wanted(home: Home, config: dict[str, Any]) -> dict[str, str] | None:
    """The input generation revoking right now would record, or `None` if the credential
    it names has never been minted."""
    material = outputs.current_secret_generation(home, config["material"])

    if material is None:
        return None

    return {"material": material}


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What revoking would do. Never destructive: a fresh certificate does not touch the
    key it revokes, it only adds a generation when its input has moved on from the one
    already revoked.
    """
    target = request["target"]
    config = target["attributes"]["config"]
    home = outputs.home_of(request)

    current = generations.current(outputs.box(home, target))
    wanted = _wanted(home, config)

    if (
        current is not None
        and wanted is not None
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
                    "inspecting the certificate against its fingerprint before it commits"
                ),
            }
        ],
    }


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Revoke `material`'s current secret key, prove the certificate names it, then commit."""
    target = request["target"]
    attributes = target["attributes"]
    config = attributes["config"]
    home = outputs.home_of(request)

    if not home.vault_is_open:
        raise Refused("the vault is closed; revoking has nothing to read the key from")

    key, material_generation = outputs.current_secret_key(
        home, config["material"], "there is nothing to revoke"
    )
    wanted = {"material": material_generation}

    revoked_box = home.artifact(attributes["class"], target["type"], target["name"])
    existing = generations.current(revoked_box)

    if existing is not None and outputs.recorded(existing) == wanted:
        return {
            "requires": [],
            "actions": [],
            "summary": f"{target['name']} already revokes {wanted['material']} as {existing.name}",
        }

    with generations.stage(revoked_box) as staged:
        revoked = staged.path / REVOCATION

        tool.run(
            [
                "sq",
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
            ]
        )

        proved, reason, fingerprint = _proof(revoked, home, config)
        if not proved:
            raise Refused(f"revocation certificate failed its own proof: {reason}")

        (staged.path / INPUTS).write_text(json.dumps(wanted))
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
    config = target["attributes"]["config"]
    home = outputs.home_of(request)

    current = generations.current(outputs.box(home, target))
    wanted = _wanted(home, config)

    observed: dict[str, Any] = {
        "generation": current.name if current else None,
        "recorded": outputs.recorded(current) if current else None,
        "wanted": wanted,
    }

    findings: list[dict[str, str]] = []

    if current is not None:
        if wanted is None:
            findings.append(
                {
                    "level": "warning",
                    "message": (
                        f"'{target['name']}' has been revoked from, but "
                        f"'{config['material']}' no longer exists to compare against"
                    ),
                    "name": FINDING,
                }
            )
        elif observed["recorded"] != wanted:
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
        "facts": {"exists": current is not None},
        "findings": findings,
    }


def _proof(revoked: Path, home: Home, config: dict[str, Any]) -> tuple[bool, str, str]:
    """Inspect the revocation certificate and compare its fingerprint against `material`'s
    own certificate -- touchless, since both are public facts and neither needs the vault.
    """
    try:
        certificate = outputs.current_certificate(
            home, config["material"], "there is nothing to compare against"
        )
    except Refused as error:
        return False, str(error), ""

    material = outputs.inspect(certificate)
    observed = outputs.inspect(revoked)

    if observed.get("fingerprint") != material.get("fingerprint"):
        return (
            False,
            (
                f"the certificate's fingerprint ({observed.get('fingerprint')}) does not "
                f"match '{config['material']}' ({material.get('fingerprint')})"
            ),
            "",
        )

    return True, "fingerprint matches", material["fingerprint"]


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """Prove the revocation certificate by fingerprint match against `material`."""
    target = request["target"]
    config = target["attributes"]["config"]
    home = outputs.home_of(request)

    current = generations.current(outputs.box(home, target))

    if current is None or not (current.path / REVOCATION).is_file():
        return {
            "result": "failed",
            "reason": f"'{target['name']}' has not been revoked from yet; there is nothing to prove",
        }

    proved, reason, fingerprint = _proof(current.path / REVOCATION, home, config)

    if proved:
        return {"result": "proved", "reason": f"{reason}, for {fingerprint}"}

    return {"result": "failed", "reason": reason}


def export(request: dict[str, Any]) -> dict[str, Any]:
    """The credential's declared name and its certificate's own fingerprint -- never the
    certificate's bytes: a revocation certificate is exactly what an attacker wants (the
    revocation itself, not what it revokes), so export hands back only what a lone
    credential's own `export` already hands back, never a shortcut around it. Touchless,
    since the certificate it reads is public.
    """
    target = request["target"]
    config = target["attributes"]["config"]
    home = outputs.home_of(request)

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
    """How to use this certificate with cryptid gone. Nothing here names cryptid or any."""
    target = request["target"]
    config = target["attributes"]["config"]
    home = outputs.home_of(request)
    name = target["name"]

    box = outputs.box(home, target)
    current = generations.current(box)

    if current is None:
        return {
            "steps": [
                Step(
                    title=f"{name}: nothing has been revoked from yet",
                    body="This output is declared but has never been revoked from, so there is nothing here to recover.",
                ).emit()
            ]
        }

    where = Step(
        title=f"{name}: where the revocation certificate is",
        body=(
            f"Every version is a directory named `<when>@<n>`, newest last, under {box}. "
            f"`{REVOCATION}` is the certificate itself -- a standard OpenPGP revocation "
            f"signature, plain and never encrypted. `{INPUTS}` records which generation "
            f"of '{config['material']}' it revokes and carries no secret material of its "
            "own."
        ),
        commands=(Command(("ls", "-1", str(box)), "the versions of this certificate"),),
    )

    use = Step(
        title=f"{name}: revoke '{config['material']}' with it",
        body=(
            "Importing this certificate and publishing the result retires the key it "
            "names permanently -- there is no undo, and OpenPGP revocation is monotonic. "
            "It needs neither the secret key nor the container: anyone holding this file "
            "can revoke, which is exactly the trade a `public`-class declaration makes "
            "(threat-model.md)."
        ),
        commands=(
            Command(
                ("gpg", "--import", str(current.path / REVOCATION)),
                "revoke it, irreversibly",
            ),
        ),
    )

    return {"steps": [step.emit() for step in (where, use)]}
