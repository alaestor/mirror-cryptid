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
    PURPOSE,
    PURPOSE_KEY_FLAG,
    SUBKEY_PURPOSES,
    USERID,
)
from .errors import Refused

# `config.expiry`'s own grammar (ADR-0038: cryptid's business, not core's) -- the same
# `y`/`mo`/`w`/`d`/`never` `rotationCadence` uses (ADR-0033, `verify.py`'s `CADENCE`),
# reused on purpose: ADR-0038's own "an operator can bind them by setting an expiry to
# match the cadence" only works if both fields read the same words. `sq --expiration`
# (`sq key generate --help`/`sq key subkey add --help`) reads `N[ymwds]` and the literal
# keyword `never` -- the same units, `never` included, one spelling apart: its `m` is
# cryptid's `mo` with the `o` dropped, everything else is identical. No day-count
# approximation needed; this is a spelling change, not a unit conversion.
EXPIRY = re.compile(r"\A(?P<count>\d+)(?P<unit>y|mo|w|d)\Z")
EXPIRY_SQ_UNIT = {"y": "y", "mo": "m", "w": "w", "d": "d"}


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
    """Refuse the credentials this segment does not implement, before anything happens.

    `algorithm` and `expiry` are this plugin's own, declared under the credential's
    `config` block (ADR-0037) rather than at its root, so they are folded back onto the
    attributes this function returns — the rest of this plugin reads them by name and has
    no reason to know they arrived nested. `expiry` is translated to `sq`'s own grammar
    here too, so `mint.py` never needs to know cryptid's duration words exist.

    ADR-0070 widens this from a single shape to two: a certification primary (`offline`,
    minted here, or `hardware`, minted only through a landing — this module's `plan`/
    `apply` have nothing to do for one of those, and say so rather than reaching for `sq`),
    and a sign/encrypt/authenticate subkey, which this module mints for either of two
    exposures that both leave the vault to be minted at all — `offline`, staying there, or
    `host-resident`, which plan/12-sealing-host-material's `age-encrypt` mechanism later
    seals for delivery elsewhere — and never mints for the third, `hardware`, which is
    `landing.py`'s to land instead.
    """
    attributes = {**target["attributes"], **target["attributes"].get("config", {})}
    purpose = attributes["purpose"]

    if purpose == PURPOSE:
        if attributes["exposure"] not in (EXPOSURE, "hardware"):
            raise Refused(
                f"'{target['name']}' is {attributes['exposure']}-exposure; a "
                f"{PURPOSE} primary is either {EXPOSURE} or hardware"
            )

        if not attributes["userids"]:
            raise Refused(f"'{target['name']}' declares no user IDs to mint under")
    elif purpose in SUBKEY_PURPOSES:
        if attributes["exposure"] not in (EXPOSURE, "hardware", "host-resident"):
            raise Refused(
                f"'{target['name']}' is {attributes['exposure']}-exposure; a "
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

    if attributes.get("expiry") is not None:
        attributes["expiry"] = sq_expiration(attributes["expiry"])

    return attributes


def secret_artifact(home: Home, name: str) -> Path:
    return home.artifact("secret", "pgp", name)


def public_artifact(home: Home, name: str) -> Path:
    return home.artifact("public", "pgp", name)


def inspect(work: Path, material: Path) -> dict[str, Any]:
    """What `sq` says about one file, as fields rather than prose."""
    prose = tool.sq(work, "inspect", str(material))

    observed: dict[str, Any] = {
        field: (match.group(1) if (match := pattern.search(prose)) else None)
        for field, pattern in FIELDS.items()
    }
    observed["userids"] = USERID.findall(prose)

    return observed


def purpose_fingerprint(work: Path, material: Path, purpose: str) -> str:
    """The fingerprint of the *key that serves `purpose`* in one certificate -- the
    primary for `certification`, and the matching subkey for every other purpose.

    `inspect`'s own `fingerprint` field is the primary's, always: `FIELDS` takes the
    first `Fingerprint:` line and a certificate's subkeys are printed under `Subkey:`
    instead. That is right for a lone credential, whose identity *is* its primary, and
    wrong for a landing, which uploads one specific key into one specific card slot --
    handing `oct admin import --dec-fp` a primary's fingerprint makes it upload the
    primary (an EdDSA certification key) into the DEC slot, algorithm attributes and
    all, which then fails every decryption while `status` still reports a fingerprint
    the certificate really does contain. Found against the hardware double, where the
    card's DEC slot read back as `EdDSA (Ed25519)` after an ECDH landing.
    """
    prose = tool.sq(work, "inspect", str(material))

    if purpose == "certification":
        match = FIELDS["fingerprint"].search(prose)

        if match is None:
            raise Refused(f"sq inspect reported no fingerprint for {material}")

        return match.group(1)

    if purpose not in PURPOSE_KEY_FLAG:
        raise Refused(
            f"no key in {material} could serve an unknown purpose '{purpose}'"
        )

    # Blocks after the first: `inspect` prints the primary first, then one section per
    # subkey, each opening with its own `Subkey:` line. Splitting on the header keeps
    # each subkey's own `Key flags:` with it rather than matching some other key's.
    for block in prose.split("Subkey:")[1:]:
        flags = FIELDS["flags"].search(block)

        if flags is not None and PURPOSE_KEY_FLAG[purpose] in flags.group(1):
            # The header's own value: splitting on `Subkey:` leaves the fingerprint as
            # the block's first word.
            words = block.split()

            if words:
                return words[0]

    raise Refused(f"{material} carries no {purpose} subkey to land")


def gate(work: Path) -> None:
    """ADR-0018's gate: generative work does not proceed on an unproven toolchain.

    Only the `sq` checks, because `sq` is the whole of this plugin's toolchain and a
    YubiKey's absence has nothing to say about minting an offline key.
    """
    # `selftest` builds its own tool home under whatever directory it is given, so it gets
    # one of its own: sharing would collide with this plugin's.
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
