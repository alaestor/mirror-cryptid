"""Fixed vocabulary: the shape this plugin knows, the filenames it owns, the key type its
own public line names itself with. Nothing here does anything; every other module reads
these."""

# The credential shape this module mints in software. `-sk` (FIDO2) key types are
# `hardware`-exposure and belong to `landing.py`'s `generate-on-card` instead
# (plan/09-hardware-credentials/05) -- `scope.check_scope` accepts `hardware` too, but
# only to report "nothing to mint here", never to reach for a software `ssh-keygen`.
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
    "sk-ssh-ed25519@openssh.com": "ed25519",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ecdsa-p256",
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

# --- Landing a resident credential, on the FIDO2 applet -------------------------------
#
# plan/09-hardware-credentials/05-ssh-on-the-fido2-applet.md.

GENERATE_ON_CARD = "generate-on-card"

# `plugin_yubikey.constants.OPENPGP`/`.PIV`'s own spelling, duplicated rather than
# imported -- no plugin reaches into another's box. Not used by any code there yet
# (ADR-0052's own caution: FIDO2 applet state is uncoverable), but `describe`'s `applet`
# field (ADR-0055) needs a name for a reset's blast radius to key on regardless.
APPLET = "fido2"

# `-t`'s hardware-key variants, the same shape `KEYGEN_FLAGS` gives the software ones --
# `-sk` is the whole of the difference, confirmed against `ssh-keygen(1)`'s own synopsis
# rather than assumed from the software table above.
SK_KEYGEN_FLAGS: dict[str, tuple[str, ...]] = {
    "ed25519": ("-t", "ed25519-sk"),
    "ecdsa-p256": ("-t", "ecdsa-sk"),
}

# The record this plugin writes for a landing it minted -- unlike `pgp`/`age`, there is no
# read-only way to ask the authenticator what it holds (no `oct status`, no
# `age-plugin-yubikey --identity`), so this is the only source `probe` has for what was
# ever landed; it cannot be cross-checked live (task 05's own note).
LANDING_RECORD = "landing.json"
