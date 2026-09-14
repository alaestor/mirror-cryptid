"""Resolve the artifact-producing name for a declared credential."""

from typing import Any


def credential_artifact_name(schema: dict[str, Any], credential: str, side: str) -> str:
    """Return the credential or its unique landing that produces ``side``."""
    attributes = schema.get("credentials", {}).get(credential, {})
    if attributes.get("policy", {}).get("maxExposure") != "hardware":
        return credential

    producers = [
        name
        for name, landing in schema.get("landings", {}).items()
        if landing.get("credential") == credential
        and side in landing.get("artifacts", {})
    ]
    return producers[0] if len(producers) == 1 else credential
