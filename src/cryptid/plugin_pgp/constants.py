"""Fixed vocabulary: the shapes this plugin knows, the filenames it owns, the patterns it
reads `sq`'s prose with. Nothing here does anything; every other module reads these."""

import re
from datetime import timedelta
from pathlib import Path

# The credential shapes this segment implements. Anything else is refused rather than
# approximated: a `hardware` PGP credential needs a card, and pretending otherwise would
# mint offline key material for a credential declared never to have any.
PURPOSE = "certification"
EXPOSURE = "offline"

# How close an expiry may come before this plugin says so. `verify`'s own operational
# constant moved here with the check it belongs to (ADR-0038): `algorithm` and `expiry`
# are this plugin's vocabulary, and a threshold for judging one is no less so.
WARNING_WINDOW = timedelta(days=30)

# The schema's `algorithm` is the plugin's own vocabulary (schema.md), so translating it
# into `sq`'s cipher suite is this plugin's job and nobody else's.
CIPHER_SUITES = {
    "ed25519": "cv25519",
    "rsa4096": "rsa4k",
}

# `sq inspect` names an algorithm family where the schema names a curve. Inverting the
# cipher-suite mapping would not do it: several suites report the same family.
ALGORITHMS = {
    "EdDSA": "ed25519",
    "RSA": "rsa4096",
}

KEY = "key.pgp"
CERT = "cert.pgp"
REVOCATION = "revocation.pgp"

# `sq` 1.4 has no machine-readable output, so `probe` reads the prose. `selftest`'s
# `sq.inspect-fingerprint` check is what makes that load-bearing rather than incidental:
# a release that reformats these lines fails there instead of here.
FIELDS = {
    "fingerprint": re.compile(r"^\s*Fingerprint:\s*(\S+)\s*$", re.MULTILINE),
    "algorithm": re.compile(r"^\s*Public-key algo:\s*(.+?)\s*$", re.MULTILINE),
    "created": re.compile(r"^\s*Creation time:\s*(.+?)\s*$", re.MULTILINE),
    "expires": re.compile(r"^\s*Expiration time:\s*(.+?)\s*$", re.MULTILINE),
    "flags": re.compile(r"^\s*Key flags:\s*(.+?)\s*$", re.MULTILINE),
}

USERID = re.compile(r"^\s*UserID:\s*(.+?)\s*$", re.MULTILINE)

# `sq keyring list` prints one line per certificate: "<n>. <fingerprint> <primary
# userid>". A group's `probe` reads a keyring rather than a lone certificate, so it needs
# this instead of `FIELDS`.
FINGERPRINT = re.compile(r"^\d+\.\s+([0-9A-Fa-f]{40})\s", re.MULTILINE)

# Where the printed sequence tells a person to put `sq`'s scratch home. `apply` uses a
# temporary directory whose name nobody could predict, and a printed command has to be one
# somebody can actually type, so this is the single word that differs between the sequence
# `plan` shows and the one `apply` runs. Everything else is the same words.
PRINTED_HOME = Path("/tmp/pgp-work/sq-home")

# The operations this plugin can be asked to explain. One, so far, and it is the one that
# creates the key: `rotate` and the rest arrive with the segments that implement them,
# rather than being listed here as something `explain` would have to invent an answer for.
OPERATIONS = ("apply",)

# `sq` reports an expiry as a local-looking timestamp with a parenthetical duration after
# it. This plugin judges it, so the date is normalized here rather than leaving that
# judgment to learn one tool's prose.
EXPIRES = re.compile(r"\A(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC")
