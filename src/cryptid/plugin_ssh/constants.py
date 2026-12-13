"""Fixed vocabulary: the shape this plugin knows, the filenames it owns, the key type its
own public line names itself with. Nothing here does anything; every other module reads
these."""

PURPOSE = "authentication"
PURPOSES = (PURPOSE, "signing")
EXPOSURE = "offline"
HARDWARE = "hardware"

PRIVATE = "key"
PUBLIC = "key.pub"

KEYGEN_FLAGS: dict[str, tuple[str, ...]] = {
    "ed25519": ("-t", "ed25519"),
    "ecdsa-p256": ("-t", "ecdsa", "-b", "256"),
    "mldsa44-ed25519": ("-t", "mldsa44-ed25519"),
}

KEY_TYPES: dict[str, str] = {
    "ssh-ed25519": "ed25519",
    "ecdsa-sha2-nistp256": "ecdsa-p256",
    "ssh-mldsa44-ed25519": "mldsa44-ed25519",
    "sk-ssh-ed25519@openssh.com": "ed25519",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ecdsa-p256",
}

NAMESPACE = "cryptid-proof@cryptid"

PRINCIPAL = "cryptid-proof"

PAYLOAD_SIZE = 32

OPERATIONS = ("apply",)


GENERATE_ON_CARD = "generate-on-card"
COPY_TO_PIV = "copy-to-piv"

APPLET = "fido2"
PIV_APPLET = "piv"
APPLETS_BY_RECIPE: dict[str, str] = {
    COPY_TO_PIV: PIV_APPLET,
    GENERATE_ON_CARD: APPLET,
}

SK_KEYGEN_FLAGS: dict[str, tuple[str, ...]] = {
    "ed25519": ("-t", "ed25519-sk"),
    "ecdsa-p256": ("-t", "ecdsa-sk"),
}

LANDING_RECORD = "landing.json"
