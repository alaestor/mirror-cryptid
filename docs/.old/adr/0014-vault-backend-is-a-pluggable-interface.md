# Vault backend is a pluggable interface; LUKS is default, age stays live behind it

The vault container sits behind a five-verb interface (`init`/`open`/`close`/`status`/`rekey`)
rather than a hardcoded assumption of a mounted device, because the legacy scripts baked
a mountpoint into every path they touched, and that coupling is exactly what made them
unable to run anywhere but the original ISO. LUKS is the default backend for its
maturity and kernel-level tooling; an age-encrypted-tarball backend stays live behind
the same interface as a materially stronger recovery story (`age -d vault.age | tar x`,
no loop devices, no root). Neither backend is a fork in the design: both are
passphrase-only, and once open, a vault is just a folder path to the rest of cryptid
regardless of which backend produced it — any stronger guarantee a future backend might
offer (deniability, a hidden container) is the operator's policy choice on top of this
floor, not something cryptid's core assumes or depends on.

**Considered:** treating LUKS as the only backend and adding age later as a special
case. Rejected — that would re-encode the same device-shaped assumption the legacy
scripts had, just with a different device.
