"""Fixed vocabulary: the shapes this plugin knows, the filenames it owns, the patterns it
reads `sq`'s prose with. Nothing here does anything; every other module reads these."""

import re
from datetime import timedelta
from pathlib import Path

# The credential shapes this segment implements. Anything else is refused rather than
# approximated. ADR-0070: a certification primary may be `offline` (minted here, by `sq`)
# or `hardware` (minted only through a landing, `oct admin generate` -- this plugin's own
# `plan`/`apply` on the credential itself has nothing to mint). A sign/encrypt/authenticate
# subkey is `offline` only here -- it is minted into the vault so `copy-to-card` has
# material to stage; a `hardware`-exposure subkey is landed straight onto a token and never
# passes through this module (`landing.py`'s own scope).
PURPOSE = "certification"
EXPOSURE = "offline"

# The purposes a subkey (never the primary) may declare -- `PURPOSE_SLOT`'s own keys,
# below, duplicated as a plain tuple here because that mapping is landing-specific and this
# one is read before any landing exists.
SUBKEY_PURPOSES = ("signing", "encryption", "authentication")

# `sq key subkey add`'s own capability flags, one per subkey purpose. `--can-encrypt`
# takes a value; `universal` is both storage and transport, and this plugin draws no
# distinction between them -- the schema's `purpose` doesn't either (schema.md).
# `sq inspect`'s own "Key flags:" wording, one per subkey purpose -- what tells a
# certificate's subkey blocks apart when a landing has to name *which* key it is
# uploading (`scope.purpose_fingerprint`). `encryption` reads as "transport encryption,
# data-at-rest encryption" for a `--can-encrypt=universal` subkey, so the shared word is
# what is matched, the same way `SUBKEY_CAPABILITY` draws no storage/transport
# distinction.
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

# `pgp-revoke` (ADR-0080): the mechanism's own output filename, inside its own `outputs`
# box the same way `KEY`/`CERT` are inside a credential's -- no longer written into a
# certification primary's own public box (`mint.py`'s job before ADR-0080 corrected it).
# `INPUTS` records the input generation `apply` revoked from, since `sq key revoke` stamps
# its own signature with the current time on every run and cannot be compared byte-for-byte
# (`age-encrypt`'s own "currency is judged by inputs, never bytes", ADR-0071, carried over
# unmodified) -- `plan`/`probe` read it back rather than re-deriving.
REVOCATION = "revocation.pgp"
INPUTS = "inputs.json"

# `sq key revoke`'s own mandatory `--reason`/`--message` flags, fixed to the same values
# `sq key generate --rev-cert` itself defaults to for its built-in "emergency" certificate
# (verified empirically against a real `sq` 1.4: `unspecified`/empty). This is a
# pre-generated certificate, not an act of revocation -- the operator forms their own
# reason and message at the moment they actually publish it, which this plugin cannot know
# in advance and does not pretend to.
REVOKE_REASON = "unspecified"
REVOKE_MESSAGE = ""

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

# --- Landing an on-card keyset (SIG/DEC/AUT), on the OpenPGP applet -------------------
#
# ADR-0075, ADR-0076: see `landing.py`'s module docstring.

GENERATE_ON_CARD = "generate-on-card"
COPY_TO_CARD = "copy-to-card"

# `plugin_yubikey.constants.OPENPGP`'s own spelling, duplicated rather than imported —
# no plugin reaches into another's box.
APPLET = "openpgp"

# The purpose a landed `pgp` credential may declare, to `oct status`'s own field name for
# that slot and the flag that skips generating it (`None` for SIG, which `admin generate`
# has no flag to skip -- see `landing.py`). One-to-one from `purpose`
# (ADR-0064/schema.md#landing): there is no `slot` field to declare, so this is the only
# place that mapping lives. `certification` and `signing` share the SIG slot's field names
# because they share the physical slot -- never at once, the schema's own SIG-collision
# assertion refuses two landings naming it on one device -- but never *generated*: ADR-0076
# makes SIG's `generate-on-card` shape the keyset's certification primary alone; a
# sign-purpose subkey lands there only through `copy-to-card`, under an offline primary
# `sq` can still author a backsig for (`landing.py`'s own `check_landing_scope`, ADR-0075).
PURPOSE_SLOT = {
    "certification": ("signature_key", None),
    "signing": ("signature_key", None),
    "encryption": ("decryption_key", "--no-dec"),
    "authentication": ("authentication_key", "--no-aut"),
}

# `oct admin touch`'s own `--key` vocabulary for the same three slots
# (`BasePlusAttKeySlot`, `#[value(rename_all = "UPPER")]` in `openpgp-card-tools`' own
# source) -- a separate spelling from `PURPOSE_SLOT`'s `oct status` field names, so kept
# as its own mapping rather than derived from one.
PURPOSE_TOUCH_SLOT = {
    "certification": "SIG",
    "signing": "SIG",
    "encryption": "DEC",
    "authentication": "AUT",
}

# `oct admin import`'s own per-slot fingerprint-selection flags (`admin.rs`'s
# `ImportCommand`, `--sig-fp`/`--dec-fp`/`--aut-fp`): naming exactly the fingerprint this
# landing owns is what keeps `copy-to-card` from importing more of the TSK than this one
# purpose's key -- a subkey's own `key.pgp` carries its `certifiedBy` primary's secret
# material too (`sq key subkey add`'s `--output` is the whole updated keyring), and an
# unnamed role is never imported (`oct admin import --help`, confirmed against
# `openpgp-card-tools`' own `commands/admin.rs`: `keys_pick_explicit` selects only what it
# is asked for).
PURPOSE_IMPORT_FLAG = {
    "certification": "--sig-fp",
    "signing": "--sig-fp",
    "encryption": "--dec-fp",
    "authentication": "--aut-fp",
}

# The schema's `algorithm` (this plugin's own vocabulary, ADR-0038) to `oct admin
# generate`'s `--algo` value, read from `nixpkgs#openpgp-card-tools.src`'s own
# `commands/admin.rs` (`enum Algo`, clap's default kebab-case rendering) rather than
# guessed from `--help`. A different vocabulary from `CIPHER_SUITES` above: that one is
# `sq`'s, this one is `oct`'s, and they are not required to agree in spelling.
OCT_ALGORITHMS = {
    "ed25519": "curve25519",
    "rsa4096": "rsa4096",
}

# The record this plugin writes for a landing it minted or adopted -- never a secret-class
# stub, because `oct` keeps no keyring of its own to point at (ADR-0067). What it holds is
# exactly what `oct status` reports back, unauthenticated, so `probe` never needs a PIN.
LANDING_RECORD = "landing.json"

# ADR-0077: AUT gets no functional half of `proof` for now -- no pinned tool (`oct`, `sq`)
# sends `INTERNAL AUTHENTICATE`, unlike SIG/DEC's `oct sign`/`oct decrypt`. Deferred, not
# solved: real functional coverage means driving `gpg-agent --enable-ssh-support` for an
# actual SSH handshake, which is real, separate work nobody has built yet. This message is
# what any future `proof` implementation must surface for an `authentication`-purpose
# landing's functional check -- binding still runs, this does not -- rather than silently
# reporting success or skipping the finding entirely.
AUT_PROOF_UNSUPPORTED = (
    "AUT's functional check (a real authentication challenge) has no pinned-tool surface "
    "yet -- neither `oct` nor `sq` sends INTERNAL AUTHENTICATE -- and is deferred per "
    "ADR-0077 until there is real demand for it; only the certification binding was "
    "checked for this subkey"
)

# `sq inspect`'s own verdict on whether a certificate's binding signatures actually verify
# -- what `proof`'s binding check reads, rather than trusting the structural presence
# `FIELDS` parses. Confirmed empirically against the hardware double: a hand-corrupted
# subkey binding signature makes `sq inspect` print "Invalid: ..." under that subkey and a
# trailing "Bad Signatures: N" line; a genuine one prints neither. This is what makes
# `oct pubkey`'s live reconstruction (see `landing.py`'s `pubkey_command`) a real
# cryptographic check and not merely "did the card answer".
BAD_SIGNATURES = re.compile(r"Bad Signatures:\s*(\d+)")

# Throwaway content for `proof`'s functional check -- SIG signs it and `sq verify`s the
# result against the live-reconstructed certificate; DEC has `sq` encrypt to that same
# certificate and `oct decrypt` round-trips it back. Never real material, the same idiom
# `scope.gate`'s selftest checks use.
PROOF_SAMPLE = b"cryptid pgp landing proof\n"
