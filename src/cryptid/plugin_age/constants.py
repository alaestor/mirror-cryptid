"""Fixed vocabulary: the shape this plugin knows, the filenames it owns, the prefixes it
reads a recipient's algorithm from. Nothing here does anything; every other module reads
these."""

# The credential shape this segment implements. Anything else is refused rather than
# approximated: a `hardware` age credential needs a card, and minting offline material for
# a credential declared never to have any would be worse than refusing.
PURPOSE = "encryption"
EXPOSURE = "offline"

IDENTITY = "identity.txt"
RECIPIENT = "recipient.txt"

# `age-encrypt` (ADR-0071/ADR-0078): the mechanism's own two filenames, inside its own
# `outputs`-kind box the same way `IDENTITY`/`RECIPIENT` are inside a credential's.
# `INPUTS` records the input generations `apply` sealed, since ciphertext is randomised
# and cannot be compared byte-for-byte the way a group's merge can (ADR-0071's "currency
# is judged by inputs, never bytes") -- `plan`/`probe` read it back rather than re-deriving.
SEALED = "sealed.age"
INPUTS = "inputs.json"

# The schema's `algorithm` is age's own vocabulary (schema.md), so translating it into
# `age-keygen`'s flag is this plugin's job. `x25519` needs no flag at all.
KEYGEN_FLAG: dict[str, tuple[str, ...]] = {
    "x25519": (),
    "mlkem768x25519": ("-pq",),
}

# `age`'s own Bech32 prefixes, read straight off the recipient with the vault shut
# (task's "What age is, mechanically"). Order matters: `age1pq1…` also starts with `age1`,
# so the more specific prefix has to be tried first.
PREFIXES: tuple[tuple[str, str], ...] = (
    ("age1pq1", "mlkem768x25519"),
    ("age1", "x25519"),
)

# The random payload proved against is 32 bytes: enough to be meaningless as a message and
# cheap enough to draw fresh every call (docs/plugins.md#where-the-plaintext-goes).
PAYLOAD_SIZE = 32

# The operations this plugin can be asked to explain. One, so far, and it is the one that
# creates the key: rotation and the rest arrive with the segments that implement them.
OPERATIONS = ("apply",)

# --- Landing an identity on the PIV applet (plan/09-hardware-credentials/04) ----------

GENERATE_ON_CARD = "generate-on-card"

# `plugin_yubikey.constants.PIV`'s own spelling, duplicated rather than imported -- no
# plugin reaches into another's box (`plugin_pgp.constants.APPLET`'s own comment carries
# the same reasoning for OpenPGP).
APPLET = "piv"

# `age-plugin-yubikey`'s own Bech32 HRPs (`main.rs`'s `IDENTITY_PREFIX`/
# `RECIPIENT_PREFIX`, `nixpkgs#age-plugin-yubikey.src`, pinned 0.5.1). The identity's own
# HRP already ends in the hyphen the format's examples show; the recipient's does not --
# `bech32.encode` adds the `1` separator either way.
IDENTITY_STUB_PREFIX = "age-plugin-yubikey-"
RECIPIENT_PREFIX = "age1yubikey"

# What a landing writes, inside its own secret/public boxes (ADR-0067: the identity stub
# is `secret`-class, the same "represents a secret, deployed with secrets" reasoning that
# stub carries for any hardware credential -- unlike `plugin_pgp.landing`, which never
# gets one at all, `oct` keeping no keyring to derive one from).
STUB = "identity.txt"
LANDING_RECORD = "landing.json"
