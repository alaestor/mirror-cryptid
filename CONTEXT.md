# Cryptid glossary

**App home directory**: The local directory containing the schema, public artifacts, vault container, and recovery instructions.

**Artifact**: A file or other result Cryptid produces. Every artifact has a `secret` or `public` confidentiality class.

**Credential**: An artifact used to authenticate, encrypt, or sign. PGP, age, and SSH keys are credentials.

**Vault**: The encrypted store that holds secret artifacts. Its backend is selected by `vault.provider`.

**Plugin**: An executable and schema module that adds a credential mechanism, device support, or output mechanism.

**Recipe**: A named operation supplied by a plugin. It declares the inputs it needs, the artifact it produces, and its proof.

**Device**: A declared hardware token. Its record identifies the physical token and may declare applet provisioning.

**Applet**: An independent application on a device, such as OpenPGP, PIV, or FIDO2.

**Provisioning**: Resetting and configuring a declared applet. It is separate from placing a credential on it.

**Landing**: A credential's placement on a device. A landing has its own recipe and artifacts.

**Generation**: One complete version of an artifact stored by Cryptid. `cryptid path` resolves the current generation by default.
