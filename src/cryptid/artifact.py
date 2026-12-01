"""Resolve which declaration produces credential material."""

from collections.abc import Collection
from typing import Any


def credential_name(name: str) -> str:
    """Return the credential entity named by a public or private artifact."""
    for suffix in (".public", ".private"):
        if name.endswith(suffix):
            return name.removesuffix(suffix)
    return name


def promised_side(promised: Collection[str], selector: str, side: str) -> bool:
    """Whether an earlier plan may change this credential's named side."""
    name = credential_name(selector)
    return name in promised or f"{name}.{side}" in promised


def generated_landing(schema: dict[str, Any], credential: str) -> str | None:
    """Return the unique landing that mints ``credential``, if one is declared."""
    credential = credential_name(credential)
    producers = [
        name
        for name, landing in schema.get("landings", {}).items()
        if landing.get("credential") == credential
        and landing.get("recipe") == "generate-on-card"
    ]
    return producers[0] if len(producers) == 1 else None


def credential_artifact_name(schema: dict[str, Any], credential: str, side: str) -> str:
    """Return the declaration whose recipe produces one credential side."""
    credential = credential_name(credential)
    landing = generated_landing(schema, credential)
    if landing:
        if side in schema["landings"][landing].get("artifacts", {}):
            return landing
        raise ValueError(
            f"'{credential}' has no {side} artifact; its landing mints on card"
        )
    return credential


def box_name(
    target, schema: dict[str, Any] | None = None, side: str | None = None
) -> str:
    """Canonical storage owner, independent of selector spelling."""
    if target.kind == "deviceSecrets":
        return f"{target.attributes['device']}/{target.attributes['applet']}"
    if target.kind in ("artifacts", "credentials"):
        credential = target.attributes.get("credential", target.name)
        return credential_artifact_name(
            schema or {}, credential, side or target.attributes.get("class", "public")
        )
    return target.name
