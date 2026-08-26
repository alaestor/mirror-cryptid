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
