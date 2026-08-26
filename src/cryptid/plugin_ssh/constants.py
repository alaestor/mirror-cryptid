"""Fixed vocabulary: the shape this plugin knows, the filenames it owns, the key type its
own public line names itself with. Nothing here does anything; every other module reads
these."""

# The credential shape this segment implements. `-sk` (FIDO2) key types are hardware and
# belong to plan/09-hardware-credentials; refusing them loudly is better than minting
# offline material for a credential declared never to have any.
PURPOSE = "authentication"
EXPOSURE = "offline"

PRIVATE = "key"
PUBLIC = "key.pub"

# The schema's `algorithm` is OpenSSH's own vocabulary, so translating it into
# `ssh-keygen`'s flags is this plugin's job. Two entries rather than the format's full
# list: `rsa` and `dsa` are deliberately absent (nothing here wants to mint them), and the
# `-sk` variants arrive with the hardware segment.
KEYGEN_FLAGS: dict[str, tuple[str, ...]] = {
    "ed25519": ("-t", "ed25519"),
    "ecdsa-p256": ("-t", "ecdsa", "-b", "256"),
}

# The first field of a public key line, which is the key type naming itself
# (PROTOCOL.key; research cluster 1). `probe` reads the algorithm off this with the vault
# shut, the way `plugin_age` reads it off a recipient's Bech32 prefix. The mapping is not
# onto: `ecdsa-sha2-nistp256` names its curve, but `ssh-rsa` would not name its modulus
# size, which is why no `rsa` entry could be read back with the same confidence.
KEY_TYPES: dict[str, str] = {
    "ssh-ed25519": "ed25519",
    "ecdsa-sha2-nistp256": "ecdsa-p256",
}

# The signature namespace every proof signs under. `ssh-keygen -Y` requires one, it is
# not a secret, and it is deliberately not `file` (the namespace `git` and friends use):
# a signature made proving a key works must not be replayable as a signature over
# somebody's document.
NAMESPACE = "cryptid-proof@cryptid"

# The principal an allowed-signers line is written under during a proof. Never leaves this
# process: it exists because `ssh-keygen -Y verify` demands a principal to match on.
PRINCIPAL = "cryptid-proof"

# The random payload signed over is 32 bytes, drawn fresh every call, for the reason
# `plugin_age`'s is: a constant payload makes a passing proof forgeable by a stale
# signature lying around (docs/plugins.md#where-the-plaintext-goes).
PAYLOAD_SIZE = 32

# The operations this plugin can be asked to explain. One, so far, and it is the one that
# creates the key.
OPERATIONS = ("apply",)
