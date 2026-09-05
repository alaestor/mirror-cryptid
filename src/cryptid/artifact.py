"""Resolve the artifact-producing name for a declared credential."""

from typing import Any


def credential_artifact_name(schema: dict[str, Any], credential: str, side: str) -> str:
    """Return the credential or its unique landing that produces ``side``.

    Ordinary credentials own their artifacts directly. Hardware credentials do not:
    ADR-0064 makes each landing a first-class artifact, and the landing owns the public
    half and any host-side secret stub. Groups still name credentials because membership
    is about credential identity, so their reads must follow that ownership edge.
    """
    attributes = schema.get("credentials", {}).get(credential, {})
    if attributes.get("exposure") != "hardware":
        return credential

    producers = [
        name
        for name, landing in schema.get("landings", {}).items()
        if landing.get("credential") == credential
        and side in landing.get("artifacts", {})
    ]
    return producers[0] if len(producers) == 1 else credential
