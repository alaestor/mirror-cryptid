# Overview

Cryptid manages the lifecycle of credentials declared in Nix. A declaration identifies credentials, devices, groups, and derived outputs. Cryptid evaluates it at runtime, plans the selected targets, and expands downstream derived work. It orders selected dependencies but does not generally select missing upstream work. Select those prerequisites explicitly.

Each artifact is either `secret` or `public`. Secret artifacts live under the app home's encrypted vault. Public artifacts live beside it. Cryptid stores generated artifacts in generations and exposes their current location through `cryptid path`.

Credentials may be offline, host-resident, or hardware-resident. A landing places a credential on a named device. Device provisioning is separate. Initial provisioning resets the declared applet and installs authenticators; subsequent provisioning rotates stored authenticators. Retry limits can be set during initial provisioning. Transport policies are not supported.

Cryptid supports PGP, age, SSH, and YubiKey device management. The core invokes plugins as separate executables over JSON on standard input and output. Vault backends stay in the core process.

Cryptid does not deploy files to hosts. Use `cryptid path` in your own deployment script after a successful apply.
