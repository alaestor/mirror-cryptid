"""Fixed vocabulary: the shapes this plugin knows, the filenames it owns, and the
patterns it reads `sq` and `oct` output with."""

import re
from dataclasses import dataclass
from datetime import timedelta

PURPOSE = "certification"
EXPOSURE = "offline"

SUBKEY_PURPOSES = ("signing", "encryption", "authentication")


@dataclass(frozen=True)
class PurposeSpec:
    """Single source of truth for per-purpose OpenPGP flags and card slots."""

    slot_key: str
    touch_slot: str
    import_flag: str
    sq_capability: tuple[str, ...] = ()


PURPOSES: dict[str, PurposeSpec] = {
    "certification": PurposeSpec(
        slot_key="signature_key",
        touch_slot="SIG",
        import_flag="--sig-fp",
    ),
    "signing": PurposeSpec(
        slot_key="signature_key",
        touch_slot="SIG",
        import_flag="--sig-fp",
        sq_capability=("--can-sign",),
    ),
    "encryption": PurposeSpec(
        slot_key="decryption_key",
        touch_slot="DEC",
        import_flag="--dec-fp",
        sq_capability=("--can-encrypt=universal",),
    ),
    "authentication": PurposeSpec(
        slot_key="authentication_key",
        touch_slot="AUT",
        import_flag="--aut-fp",
        sq_capability=("--can-authenticate",),
    ),
}

WARNING_WINDOW = timedelta(days=30)

CIPHER_SUITES = {
    "ed25519": "cv25519",
    "rsa4096": "rsa4k",
}

KEY = "key.pgp"
CERT = "cert.pgp"

REVOCATION = "revocation.pgp"
CERTIFICATION = "certification.pgp"
INPUTS = "inputs.json"

REVOKE_REASON = "unspecified"
REVOKE_MESSAGE = ""

FIELDS = {
    "fingerprint": re.compile(r"^\s*Fingerprint:\s*(\S+)\s*$", re.MULTILINE),
    "algorithm": re.compile(r"^\s*Public-key algo:\s*(.+?)\s*$", re.MULTILINE),
    "bits": re.compile(r"^\s*Public-key size:\s*(\d+) bits\s*$", re.MULTILINE),
    "created": re.compile(r"^\s*Creation time:\s*(.+?)\s*$", re.MULTILINE),
    "expires": re.compile(r"^\s*Expiration time:\s*(.+?)\s*$", re.MULTILINE),
    "flags": re.compile(r"^\s*Key flags:\s*(.+?)\s*$", re.MULTILINE),
}

USERID = re.compile(r"^\s*UserID:\s*(.+?)\s*$", re.MULTILINE)

FINGERPRINT = re.compile(r"^\d+\.\s+([0-9A-Fa-f]{40})\s", re.MULTILINE)
HEX_FINGERPRINT = re.compile(r"\A[0-9A-Fa-f]{40}\Z")

OPERATIONS = ("apply",)

EXPIRES = re.compile(r"\A(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC")

GENERATE_ON_CARD = "generate-on-card"
COPY_TO_CARD = "copy-to-card"

APPLET = "openpgp"

OCT_ALGORITHMS = {
    "ed25519": "curve25519",
    "rsa4096": "rsa4096",
}

LANDING_RECORD = "landing.json"

AUT_PROOF_UNSUPPORTED = (
    "AUT's functional check (a real authentication challenge) has no pinned-tool surface "
    "yet -- neither `oct` nor `sq` sends INTERNAL AUTHENTICATE -- and is deferred until "
    "there is real demand for it; only the certification binding was checked for this "
    "subkey"
)

BAD_SIGNATURES = re.compile(r"Bad Signatures:\s*(\d+)")

PROOF_SAMPLE = b"cryptid pgp landing proof\n"
