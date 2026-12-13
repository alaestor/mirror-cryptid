"""OpenPGP card access, `oct` command builders, keyset topology, and landing records."""

import json
from pathlib import Path
from typing import Any

from .. import _plugin_io, artifact, generations
from ..cards import OCT_OUTPUT_VERSION, CardLookupError, openpgp_ident
from . import tool
from .constants import (
    APPLET,
    GENERATE_ON_CARD,
    LANDING_RECORD,
    OCT_ALGORITHMS,
    PURPOSES,
)
from .errors import Refused

TOUCH_POLICIES = frozenset({"Off", "On", "Fixed", "Cached", "CachedFixed"})
IRREVERSIBLE_TOUCH_POLICIES = frozenset({"Fixed", "CachedFixed"})


def resolve_identifier(serial: str) -> str:
    try:
        return openpgp_ident(tool.oct, serial)
    except CardLookupError as error:
        raise Refused(str(error)) from error


def status(identifier: str) -> dict[str, Any]:
    """`oct status` for one card -- read without a PIN, so `probe` and the read-only half
    of `plan`/`apply` stay touchless."""
    raw = tool.oct(
        "--output-format",
        "json",
        "--output-version",
        OCT_OUTPUT_VERSION,
        "status",
        "--card",
        identifier,
    )
    try:
        observed = json.loads(raw)
    except json.JSONDecodeError as error:
        raise Refused(
            f"oct status returned invalid JSON for {identifier}: {error}"
        ) from error
    if not isinstance(observed, dict):
        raise Refused(f"oct status returned unexpected payload for {identifier}")

    # oct prints lowercase hex; canonicalize to uppercase for comparisons and records.
    for key in {spec.slot_key for spec in PURPOSES.values()}:
        slot = observed.get(key)
        if isinstance(slot, dict) and isinstance(
            fingerprint := slot.get("fingerprint"), str
        ):
            slot["fingerprint"] = fingerprint.upper()
    return observed


def read_pin(request: dict[str, Any], device: str, role: str) -> str:
    """Read an OpenPGP card PIN from the delivered secret fd."""
    return _plugin_io.read_request_secret(
        request,
        f"pin:{device}.{APPLET}.{role}",
        Refused,
    )


def touch_policy(name: str, config: dict[str, Any]) -> str:
    policy = config["touchPolicy"]
    if not isinstance(policy, str) or policy not in TOUCH_POLICIES:
        known = ", ".join(sorted(TOUCH_POLICIES))
        raise Refused(
            f"'{name}' declares unknown touchPolicy {policy!r}; expected one of {known}"
        )
    if (
        policy in IRREVERSIBLE_TOUCH_POLICIES
        and config.get("allowIrreversible") is not True
    ):
        raise Refused(
            f"'{name}' requires config.allowIrreversible = true for {policy} touch policy; "
            "relaxing this policy requires deleting the private key"
        )
    return policy


def slot_algorithm_matches(declared: str, observed: str | None) -> bool:
    """Compare a declared schema algorithm (`ed25519` / `rsa4096`) against `oct status`."""
    if not isinstance(observed, str) or not observed.strip():
        return False
    normalized = observed.casefold()
    if declared == "ed25519":
        return "25519" in normalized
    if declared == "rsa4096":
        return "rsa" in normalized and "4096" in normalized
    return normalized == declared.casefold()


def keyset_members(schema: dict[str, Any], primary: str, device: str) -> dict[str, str]:
    """The `encryption`/`authentication` subkey credentials this keyset's `primary` mints."""
    found = {}

    for landing in schema.get("landings", {}).values():
        if (
            landing["type"] != "pgp"
            or landing["device"] != device
            or landing["recipe"] != GENERATE_ON_CARD
        ):
            continue

        credential = schema.get("credentials", {}).get(landing["credential"])

        if credential is None or credential["purpose"] not in (
            "encryption",
            "authentication",
        ):
            continue

        if (
            artifact.credential_name(credential["config"].get("certifiedBy") or "")
            or None
        ) != primary:
            continue

        found[credential["purpose"]] = landing["credential"]

    return found


def keyset_touch_policies(
    schema: dict[str, Any], primary: str, device: str
) -> dict[str, str]:
    """Touch policy for every landing minted by the primary's keyset action."""
    policies = {}
    credentials = schema.get("credentials", {})
    for name, landing in schema.get("landings", {}).items():
        if (
            landing["type"] != "pgp"
            or landing["device"] != device
            or landing["recipe"] != GENERATE_ON_CARD
        ):
            continue

        credential = credentials.get(landing["credential"])
        if credential is None or credential["purpose"] not in (
            "certification",
            "encryption",
            "authentication",
        ):
            continue
        if (
            landing["credential"] != primary
            and (
                artifact.credential_name(credential["config"].get("certifiedBy") or "")
                or None
            )
            != primary
        ):
            continue

        policies[credential["purpose"]] = touch_policy(name, landing["config"])

    return policies


def mints_on(schema: dict[str, Any], primary: str, device: str) -> bool:
    """Whether `primary` has a `generate-on-card` landing on `device`."""
    return any(
        landing["type"] == "pgp"
        and landing["device"] == device
        and landing["recipe"] == GENERATE_ON_CARD
        and landing["credential"] == primary
        for landing in schema.get("landings", {}).values()
    )


def declared_purposes(schema: dict[str, Any], device: str) -> set[str]:
    """Every `pgp` purpose this schema declares a landing for on `device`."""
    found = set()

    for landing in schema.get("landings", {}).values():
        if landing["type"] != "pgp" or landing["device"] != device:
            continue

        credential = schema.get("credentials", {}).get(landing["credential"])

        if credential is not None and credential["purpose"] in PURPOSES:
            found.add(credential["purpose"])

    return found


def generate_command(
    identifier: str,
    output: Path,
    userids: list[str],
    algorithm: str,
    include_dec: bool,
    include_aut: bool,
) -> list[str]:
    """The `oct admin generate` argv, built as a list so `plan` and `apply` share it."""
    argv = [
        "oct",
        "admin",
        "--card",
        identifier,
        "--admin-pin",
        "{admin}",
        "generate",
        "--output",
        str(output),
        "--user-pin",
        "{user}",
    ]

    if not include_dec:
        argv.append("--no-dec")

    if not include_aut:
        argv.append("--no-aut")

    for userid in userids:
        argv.append(f"--userid={userid}")

    argv.append(OCT_ALGORITHMS[algorithm])

    return argv


def import_command(
    identifier: str, keyfile: Path, purpose: str, fingerprint: str
) -> list[str]:
    """The `oct admin import` argv for `copy-to-card`.

    `oct admin import` requires only the admin PIN (`--admin-pin`). Passing the exact
    purpose fingerprint via `--sig-fp`/`--dec-fp`/`--aut-fp` ensures only the targeted
    key packet in `key.pgp` is uploaded to its corresponding card slot.
    """
    return [
        "oct",
        "admin",
        "--card",
        identifier,
        "--admin-pin",
        "{admin}",
        "import",
        PURPOSES[purpose].import_flag,
        fingerprint,
        str(keyfile),
    ]


def pubkey_command(identifier: str, userids: str | list[str]) -> list[str]:
    """`oct pubkey` argv reconstructing a live certificate from the card's public keys.

    Requires the User PIN alone (no Admin session) and causes the card's SIG slot to
    produce a fresh self-certification signature over each declared User ID.
    """
    uid_list = [userids] if isinstance(userids, str) else list(userids)
    return [
        "oct",
        "pubkey",
        "--card",
        identifier,
        "--user-pin",
        "{user}",
        *(f"--userid={uid}" for uid in uid_list),
    ]


def sign_command(identifier: str, data: Path) -> list[str]:
    """`oct sign detached` argv for proving the card's SIG slot over throwaway bytes."""
    return [
        "oct",
        "sign",
        "--card",
        identifier,
        "--user-pin",
        "{user}",
        "detached",
        str(data),
    ]


def decrypt_command(identifier: str, data: Path) -> list[str]:
    """`oct decrypt` argv for proving the card's DEC slot over throwaway ciphertext."""
    return ["oct", "decrypt", "--card", identifier, "--user-pin", "{user}", str(data)]


def touch_command(identifier: str, slot: str, policy: str) -> list[str]:
    """`oct admin touch` argv scoped to one OpenPGP card slot."""
    return [
        "oct",
        "admin",
        "--card",
        identifier,
        "--admin-pin",
        "{admin}",
        "touch",
        "--key",
        slot,
        "--policy",
        policy,
    ]


def landing_record(slot: dict[str, Any]) -> dict[str, Any]:
    """The canonical three-field JSON record stored in `landing.json`."""
    return {
        "fingerprint": slot.get("fingerprint"),
        "algorithm": slot.get("algorithm"),
        "touch_policy": slot.get("touch_policy"),
    }


def read_record(generation: generations.Generation | None) -> dict[str, Any] | None:
    if generation is None:
        return None
    return _plugin_io.read_json_record(generation.path / LANDING_RECORD, Refused)


def write_record(directory: Path, slot: dict[str, Any]) -> None:
    _plugin_io.write_json_record(directory / LANDING_RECORD, landing_record(slot))


def set_touch_policies(
    identifier: str,
    policies: dict[str, str],
    fingerprints: dict[str, str],
    admin_pin: str,
) -> dict[str, Any]:
    """Set declared policies (reversible before irreversible) and verify every slot."""
    ordered = sorted(
        policies.items(),
        key=lambda item: item[1] in IRREVERSIBLE_TOUCH_POLICIES,
    )
    try:
        for purpose, policy in ordered:
            tool.run_fd_paths(
                touch_command(identifier, PURPOSES[purpose].touch_slot, policy),
                {"{admin}": admin_pin},
            )
        observed = status(identifier)
        for purpose, policy in ordered:
            slot = observed.get(PURPOSES[purpose].slot_key) or {}
            if slot.get("fingerprint") != fingerprints[purpose]:
                raise Refused(f"unexpected {purpose} fingerprint on readback")
            if slot.get("touch_policy") != policy:
                raise Refused(
                    f"{purpose} touch policy is {slot.get('touch_policy')!r}, "
                    f"expected {policy!r}"
                )
    except Refused as error:
        raise Refused(
            f"could not set and verify touch policies on {identifier}: {error}. "
            "Key material on the device has already changed; nothing was recorded"
        ) from error
    return observed
