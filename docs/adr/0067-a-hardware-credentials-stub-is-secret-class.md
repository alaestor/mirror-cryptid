# A hardware credential's stub is `secret`-class, and its absence is not a gap

A tool that cannot hold a key keeps a file that reaches it. `ssh-keygen -K` writes what looks
like a private key and is really a FIDO2 credential handle; `age-plugin-yubikey` writes an
`AGE-PLUGIN-YUBIKEY-1...` identity naming a serial and a slot. Neither is key material. Both
are what the tool is pointed at *in place of* a private key.

[schema.md](../schema.md) defaulted a `hardware`-exposure credential's `class` to `public`, on
the reasoning that "the secret half never lands on disk". A stub is a file that lands on disk
and that every tool treats as an identity, so that default is wrong.

Cryptid stores the stub `secret`-class, in the vault, alongside the credential's public half
in plaintext state. The argument is shape rather than cryptography: a stub represents a
secret, is deployed with secrets, and ends up wherever secrets end up — the same reasoning
that leads people to encrypt agenix host stubs. Treating one as publishable also means an
attacker holding the app home directory learns the whole slot map of every token for free, and
the cost of being wrong is asymmetric.

The consequence is that `class` stops being one value for a hardware credential: it has
artifacts on both sides. `class` remains what it is for everything else, and a hardware
credential's artifacts each carry the class the producing plugin declares — the plugin already
owns the filenames inside its box, so it owns which box each file goes in. The
`hardware` ⇒ `public` default is deleted rather than inverted.

**A credential type whose tool keeps no stub has no such artifact, and that is not a gap.**
`oct` maintains no keyring, so a PGP landing produces no stub at all; the binding is the
fingerprint in the public certificate against the card's own ident, which `oct status` reads
back without a PIN. The model must tolerate the absence rather than invent a placeholder to
fill it.
