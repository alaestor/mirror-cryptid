"""What this plugin will mint, where its artifacts live, and the toolchain gate in front
of generative work."""

import re
from pathlib import Path
from typing import Any

from .. import selftest
from ..home import Home
from . import tool
from .constants import (
    CIPHER_SUITES,
    EXPOSURE,
    FIELDS,
    HEX_FINGERPRINT,
    PURPOSE,
    SUBKEY_PURPOSES,
    USERID,
)
from .errors import Refused

EXPIRY = re.compile(r"\A(?P<count>[1-9]\d*)(?P<unit>y|mo|w|d)\Z")
EXPIRY_SQ_UNIT = {"y": "y", "mo": "m", "w": "w", "d": "d"}
PUBLIC_KEY_PACKET = re.compile(
    r"^Public-(?:Key|Subkey) Packet,[^\n]*\n(.*?)(?=^\S|\Z)", re.M | re.S
)
CURVE = re.compile(r"^\s*Curve:\s*(\S+)\s*$", re.M)
SUBKEY_SPLIT = re.compile(r"(?m)^\s*Subkey:\s*")


def sq_expiration(value: str) -> str:
    """`config.expiry`, in cryptid's own duration grammar, as the `sq --expiration`
    argument that actually carries the same meaning to `sq`."""
    if value == "never":
        return value

    match = EXPIRY.fullmatch(value)

    if match is None:
        raise Refused(
            f"expiry '{value}' is not a recognized duration (expected e.g. '13mo', "
            "'3mo', '1y', or 'never')"
        )

    return f"{match['count']}{EXPIRY_SQ_UNIT[match['unit']]}"


def check_scope(target: dict[str, Any]) -> dict[str, Any]:
    """Refuse credentials this plugin does not implement before anything happens."""
    attributes = {**target["attributes"], **target["attributes"].get("config", {})}
    purpose = attributes["purpose"]
    can_sign = bool(attributes.get("canSign", False))

    if purpose == PURPOSE:
        if attributes["policy"]["maxExposure"] not in (EXPOSURE, "hardware"):
            raise Refused(
                f"'{target['name']}' is {attributes['policy']['maxExposure']}-exposure; a "
                f"{PURPOSE} primary is either {EXPOSURE} or hardware"
            )

        if not attributes["userids"]:
            raise Refused(f"'{target['name']}' declares no user IDs to mint under")
    elif purpose in SUBKEY_PURPOSES:
        if can_sign:
            raise Refused(
                f"'{target['name']}' is a {purpose} subkey and cannot set canSign; "
                "only certification primaries opt into signing capability"
            )
        if attributes["policy"]["maxExposure"] not in (
            EXPOSURE,
            "hardware",
            "host-resident",
        ):
            raise Refused(
                f"'{target['name']}' is {attributes['policy']['maxExposure']}-exposure; a "
                f"{purpose} subkey is {EXPOSURE}, hardware, or host-resident"
            )

        if not attributes.get("certifiedBy"):
            raise Refused(
                f"'{target['name']}' names no certifiedBy primary to mint this "
                f"{purpose} subkey under"
            )
    else:
        raise Refused(
            f"'{target['name']}' is a {purpose} credential; this plugin implements "
            f"only {PURPOSE} and {', '.join(SUBKEY_PURPOSES)}"
        )

    if attributes["algorithm"] not in CIPHER_SUITES:
        known = ", ".join(sorted(CIPHER_SUITES))
        raise Refused(
            f"'{target['name']}' records algorithm '{attributes['algorithm']}', which this "
            f"plugin cannot mint; it knows {known}"
        )

    attributes["canSign"] = can_sign

    if attributes.get("expiry") is not None:
        attributes["expiry"] = sq_expiration(attributes["expiry"])

    return attributes


def secret_artifact(home: Home, name: str) -> Path:
    return home.artifact("secret", "pgp", name)


def public_artifact(home: Home, name: str) -> Path:
    return home.artifact("public", "pgp", name)


def _subkey_fingerprint(block: str, material: Path, purpose: str) -> str:
    tokens = block.split()
    if not tokens or not HEX_FINGERPRINT.fullmatch(tokens[0]):
        raise Refused(
            f"sq inspect reported an unrecognized {purpose} subkey fingerprint for {material}"
        )
    return tokens[0].upper()


def inspect(
    work: Path, material: Path, purpose: str = "certification"
) -> dict[str, Any]:
    """What `sq` says about one file, as fields rather than prose."""
    prose = tool.sq(work, "inspect", str(material))
    blocks = SUBKEY_SPLIT.split(prose)
    block = purpose_block(prose, material, purpose, allow_inactive=True)

    observed: dict[str, Any] = {
        field: (match.group(1) if (match := pattern.search(block)) else None)
        for field, pattern in FIELDS.items()
    }
    observed["userids"] = USERID.findall(prose)
    primary = FIELDS["fingerprint"].search(prose)
    observed["fingerprint"] = primary.group(1) if primary else None
    observed["revoked"] = _block_revoked(blocks[0]) or _block_revoked(block)
    observed["primary_expires"] = (
        match.group(1) if (match := FIELDS["expires"].search(blocks[0])) else None
    )
    observed["has_signing_subkey"] = any(
        (flags := FIELDS["flags"].search(sub)) is not None
        and "signing" in {f.strip() for f in flags.group(1).split(",")}
        and not _block_inactive(sub)
        for sub in blocks[1:]
    )

    if observed["algorithm"] == "ECDH":
        # P-256 and Curve25519 both appear as "ECDH, 256 bits" in sq inspect.
        fingerprint = (
            observed["fingerprint"]
            if purpose == "certification"
            else _subkey_fingerprint(block, material, purpose)
        )
        dump = tool.sq(work, "packet", "dump", "--mpis", str(material))
        for packet in PUBLIC_KEY_PACKET.finditer(dump):
            content = packet.group(1)
            key = FIELDS["fingerprint"].search(content)
            if key is not None and key.group(1) == fingerprint:
                curve = CURVE.search(content)
                observed["curve"] = curve.group(1) if curve else None
                break

    return observed


def _block_revoked(block: str) -> bool:
    return any(line.lstrip().startswith("Revoked") for line in block.splitlines())


def _block_inactive(block: str) -> bool:
    return any(
        line.lstrip().startswith(("Invalid:", "Revoked", "Expired"))
        for line in block.splitlines()
    )


def purpose_block(
    prose: str, material: Path, purpose: str, *, allow_inactive: bool = False
) -> str:
    """Select the key serving the requested purpose, without mixing key fields."""
    blocks = SUBKEY_SPLIT.split(prose)
    if purpose == "certification":
        return blocks[0]
    if purpose not in SUBKEY_PURPOSES:
        raise Refused(
            f"no key in {material} could serve an unknown purpose '{purpose}'"
        )
    matches = []
    for block in blocks[1:]:
        flags = FIELDS["flags"].search(block)
        if flags is not None and purpose in flags.group(1):
            matches.append(block)
    if not matches:
        raise Refused(f"{material} carries no {purpose} subkey")
    live = [block for block in matches if not _block_inactive(block)]
    if len(live) == 1:
        return live[0]
    if len(live) > 1:
        raise Refused(
            f"{material} carries {len(live)} live {purpose} subkeys; "
            "cannot select one unambiguously"
        )
    if allow_inactive and len(matches) == 1:
        return matches[0]
    raise Refused(f"{material} carries no live {purpose} subkey")


def purpose_fingerprint(work: Path, material: Path, purpose: str) -> str:
    """The fingerprint of the *key that serves `purpose`* in one certificate -- the
    primary for `certification`, and the matching subkey for every other purpose.

    `inspect`'s own `fingerprint` field is the primary's, always: `FIELDS` takes the
    first `Fingerprint:` line and a certificate's subkeys are printed under `Subkey:`
    instead. That is right for a lone credential, whose identity *is* its primary, and
    wrong for a landing, which uploads one specific key into one specific card slot.
    """
    prose = tool.sq(work, "inspect", str(material))

    if purpose == "certification":
        match = FIELDS["fingerprint"].search(prose)

        if match is None or not HEX_FINGERPRINT.fullmatch(match.group(1)):
            raise Refused(f"sq inspect reported no valid fingerprint for {material}")

        return match.group(1).upper()

    return _subkey_fingerprint(
        purpose_block(prose, material, purpose), material, purpose
    )


def gate(work: Path) -> None:
    """Toolchain gate: generative work does not proceed on an unproven toolchain."""
    # `selftest` builds its own tool home under whatever directory it is given.
    scratch = work / "selftest"
    scratch.mkdir()

    failed = [
        result
        for result in selftest.run_checks(scratch, only="sq.")
        if result.status is selftest.Status.FAIL
    ]

    if failed:
        named = "; ".join(f"{result.name}: {result.detail}" for result in failed)
        raise Refused(f"selftest failed, so nothing was minted: {named}")
