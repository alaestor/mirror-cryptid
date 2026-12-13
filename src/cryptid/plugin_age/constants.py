"""Fixed vocabulary: the shape this plugin knows, the filenames it owns, the prefixes it
reads a recipient's algorithm from. Nothing here does anything; every other module reads
these."""

PURPOSE = "encryption"
EXPOSURE = "offline"

IDENTITY = "identity.txt"
RECIPIENT = "recipient.txt"

SEALED = "sealed.age"
INPUTS = "inputs.json"

KEYGEN_FLAG: dict[str, tuple[str, ...]] = {
    "x25519": ("-pq=false",),
    "mlkem768x25519": ("-pq",),
}

PREFIXES: tuple[tuple[str, str], ...] = (
    ("age1pq1", "mlkem768x25519"),
    ("age1", "x25519"),
)

PAYLOAD_SIZE = 32

OPERATIONS = ("apply",)


GENERATE_ON_CARD = "generate-on-card"

APPLET = "piv"

IDENTITY_STUB_PREFIX = "age-plugin-yubikey-"
TAG_RECIPIENT_PREFIX = "age1tag"
TAGPQ_RECIPIENT_PREFIX = "age1tagpq"
LEGACY_RECIPIENT_PREFIX = "age1yubikey"
RECIPIENT_PREFIX = TAG_RECIPIENT_PREFIX
IDENTITY_TYPES = ("tag", "tagpq")

LANDING_RECORD = "landing.json"
