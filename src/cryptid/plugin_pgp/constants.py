"""Fixed vocabulary: the shapes this plugin knows, the filenames it owns, the patterns it
reads `sq`'s prose with. Nothing here does anything; every other module reads these."""

import re
from datetime import timedelta
from pathlib import Path

PURPOSE = "certification"
EXPOSURE = "offline"

SUBKEY_PURPOSES = ("signing", "encryption", "authentication")

PURPOSE_KEY_FLAG = {
    "signing": "signing",
    "encryption": "encryption",
    "authentication": "authentication",
}

SUBKEY_CAPABILITY = {
    "signing": ["--can-sign"],
    "encryption": ["--can-encrypt=universal"],
    "authentication": ["--can-authenticate"],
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

PRINTED_HOME = Path("/tmp/pgp-work/sq-home")

OPERATIONS = ("apply",)

EXPIRES = re.compile(r"\A(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC")


GENERATE_ON_CARD = "generate-on-card"
COPY_TO_CARD = "copy-to-card"

APPLET = "openpgp"

PURPOSE_SLOT = {
    "certification": ("signature_key", None),
    "signing": ("signature_key", None),
    "encryption": ("decryption_key", "--no-dec"),
    "authentication": ("authentication_key", "--no-aut"),
}

PURPOSE_TOUCH_SLOT = {
    "certification": "SIG",
    "signing": "SIG",
    "encryption": "DEC",
    "authentication": "AUT",
}

PURPOSE_IMPORT_FLAG = {
    "certification": "--sig-fp",
    "signing": "--sig-fp",
    "encryption": "--dec-fp",
    "authentication": "--aut-fp",
}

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
