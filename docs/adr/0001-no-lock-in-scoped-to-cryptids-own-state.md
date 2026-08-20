# No-lock-in binds cryptid's own bookkeeping, not the credential material's inherent format

Cryptid must not be required to work with its own state: if our code vanished, the
app home directory, credential files, and the encrypted vault must remain fully
workable by hand with standard tools, matching the legacy scripts' property of 
being pure filesystem plumbing with no private state of their own. This decision
applies narrowly to the state cryptid itself introduces — declarations, indices,
records — rather than to every byte on disk. Opacity exists in the formats
themselves (encrypted LUKS, OpenPGP cert, etc) but not from cryptid itself.
