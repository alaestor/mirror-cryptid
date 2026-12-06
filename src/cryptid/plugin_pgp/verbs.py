"""The verbs core dispatches by name: `describe`, `plan`, `apply`, `probe`, `export`,
`recover`, `proof`, `proof-plan`, `recipe`."""

from datetime import UTC, datetime
from typing import Any

from .. import plugins
from . import credential, group, landing, mechanism, outputs, scope
from .constants import (
    APPLET,
    CERT,
    CIPHER_SUITES,
    EXPOSURE,
    KEY,
    OPERATIONS,
    PURPOSE,
    SUBKEY_PURPOSES,
)
from .credential import (
    algorithm_agrees,
    expires,
    expiry_is_not_imminent,
    facts,
    sole_certifier,
)
from .recipe import recipe

__all__ = [
    "VERBS",
    "algorithm_agrees",
    "apply",
    "describe",
    "expires",
    "expiry_is_not_imminent",
    "export",
    "facts",
    "now",
    "plan",
    "probe",
    "proof",
    "proof_plan",
    "recipe",
    "recover",
    "sole_certifier",
]


def now() -> datetime:
    return datetime.now(UTC)


def describe(_request: dict[str, Any]) -> dict[str, Any]:
    """What this plugin can do — the answer core can trust without running anything."""
    return {
        "purposes": [PURPOSE, *SUBKEY_PURPOSES],
        "exposures": [EXPOSURE, "hardware", "host-resident"],
        "contract": plugins.CONTRACT_VERSION,
        "algorithms": sorted(CIPHER_SUITES),
        "attributes": [
            "algorithm",
            "expiry",
            "purpose",
            "policy.maxExposure",
            "userids",
            "certifiedBy",
            "canSign",
        ],
        "verbs": sorted(VERBS),
        "operations": list(OPERATIONS),
        "artifacts": {
            "secret": [KEY],
            "public": [CERT],
        },
        "requires": {
            **{
                verb: [
                    "vault-unlocked",
                    {"pin": True},
                    {"card-present": True},
                    {"touch": True},
                ]
                for verb in ("plan", "apply", "proof-plan", "proof")
            },
            "probe": [{"card-present": True}],
        },
        "applet": APPLET,
    }


def proof(request: dict[str, Any]) -> dict[str, Any]:
    """Dispatch `proof` to card landings and derived outputs."""
    match request["target"]["kind"]:
        case "landings":
            return landing.landing_proof(request)
        case "outputs":
            return mechanism.mechanism_proof(request)
        case _:
            return {
                "result": "not-applicable",
                "reason": (
                    "offline OpenPGP credentials and merged certificate groups have no "
                    "separate round-trip proof; proof runs for card landings and "
                    "derived OpenPGP outputs"
                ),
            }


def proof_plan(request: dict[str, Any]) -> dict[str, Any]:
    """Declare only the requirements `proof` actually spends for this target."""
    target = request["target"]
    match target["kind"]:
        case "landings":
            return landing.landing_proof_plan(request)
        case "outputs":
            if target["attributes"].get("class") == "secret":
                return {"requires": ["vault-unlocked"]}
            return {"requires": []}
        case _:
            return {"requires": []}


def plan(request: dict[str, Any]) -> dict[str, Any]:
    """What `apply` would do. Never mutates, and never opens the vault to find out."""
    target = request["target"]
    match target["kind"]:
        case "groups":
            return group.group_plan(request)
        case "landings":
            return landing.landing_plan(request)
        case "outputs":
            return mechanism.mechanism_plan(request)
        case _:
            attributes = scope.check_scope(target)
            return credential.plan_credential(
                outputs.home_of(request),
                target,
                attributes,
                request.get("promised", []),
                request.get("schema", {}),
            )


def apply(request: dict[str, Any]) -> dict[str, Any]:
    """Mint, land, merge, or derive according to target kind."""
    target = request["target"]
    match target["kind"]:
        case "groups":
            return group.group_apply(request)
        case "landings":
            return landing.landing_apply(request)
        case "outputs":
            return mechanism.mechanism_apply(request)
        case _:
            attributes = scope.check_scope(target)
            return credential.apply_credential(
                outputs.home_of(request),
                target,
                attributes,
                request.get("schema", {}),
            )


def probe(request: dict[str, Any]) -> dict[str, Any]:
    """Observed reality off disk, certificates, or hardware without mutating."""
    match request["target"]["kind"]:
        case "groups":
            return group.group_probe(request)
        case "landings":
            return landing.landing_probe(request)
        case "outputs":
            return mechanism.mechanism_probe(request)
        case _:
            return credential.probe_credential(request, now_fn=now)


def export(request: dict[str, Any]) -> dict[str, Any]:
    """Emit the public certificate, merged keyring, or mechanism export."""
    match request["target"]["kind"]:
        case "groups":
            return group.group_export(request)
        case "outputs":
            return mechanism.mechanism_export(request)
        case _:
            return credential.export_credential(request)


def recover(request: dict[str, Any]) -> dict[str, Any]:
    """How to use declared OpenPGP material with cryptid gone."""
    match request["target"]["kind"]:
        case "groups":
            return group.group_recover(request)
        case "landings":
            return landing.landing_recover(request)
        case "outputs":
            return mechanism.mechanism_recover(request)
        case _:
            return credential.recover_credential(request)


VERBS = {
    "recipe": recipe,
    "describe": describe,
    "plan": plan,
    "apply": apply,
    "probe": probe,
    "export": export,
    "recover": recover,
    "proof": proof,
    "proof-plan": proof_plan,
}
