# Cryptid

Cryptid declares cryptographic credentials in a Nix schema, mints them, and places them on
hardware. This glossary fixes the vocabulary the rest of the project is written in.

## Language

**App home directory**:
The local directory holding the schema, public artifacts, vault container, and recovery
instructions.
_Avoid_: App dir, workspace

**Artifact**:
An independently addressable result Cryptid produces. An artifact owns its generations,
dependencies, path, proof, and `secret` or `public` confidentiality class.
_Avoid_: Output, product

**Credential**:
An artifact used to authenticate, encrypt, or sign. PGP, age, and SSH keys are credentials.
_Avoid_: Key material, secret

**Vault**:
The encrypted store that holds secret artifacts. Its backend is selected by
`vault.provider`.
_Avoid_: Keystore, safe

**Plugin**:
An executable and schema module that adds a credential mechanism, device support, or output
mechanism.
_Avoid_: Provider, extension

**Recipe**:
A named operation supplied by a plugin. It declares the inputs it needs, the artifact it
produces, and its proof.
_Avoid_: Action, task

**Device**:
A declared hardware token. Its record identifies the physical token and may declare applet
provisioning.
_Avoid_: Key, dongle

**Applet**:
An independent application on a device, such as OpenPGP, PIV, or FIDO2.
_Avoid_: App, application

**Slot**:
A named key position within an applet, such as the OpenPGP applet's SIG or PIV's 9C. An
applet's specification fixes which slots it has.
_Avoid_: Key ref, keyref, position

**Provisioning**:
Resetting and configuring a declared applet. It is separate from placing a credential on
it.
_Avoid_: Setup, initialisation

**Landing**:
A credential's placement on a device. A landing has its own recipe and artifacts.
_Avoid_: Install, deployment

**Generation**:
One complete version of an artifact stored by Cryptid. `cryptid path` resolves the current
generation by default.
_Avoid_: Version, revision, snapshot
