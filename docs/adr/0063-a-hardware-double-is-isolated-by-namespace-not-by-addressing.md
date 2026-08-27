# A hardware double is isolated by namespace, not by addressing

Tier two of [ADR-0052](0052-simulated-hardware-is-layered-at-the-applet-boundary.md) drives
the real pinned `oct` and `ykman` against a virtual card, and the subset it drives is the
destructive one — `ykman piv reset`, `oct system factory-reset`. The machines this runs on
are developer machines, where a real token is plugged in and a system `pcscd` is already
serving `gpg-agent` for git signing. The natural safety measure is to name the virtual
reader in each invocation, but that is addressing, not isolation: it holds only for as long
as every invocation is written correctly, it fails open, and the mistake it fails to prevent
destroys a key that cannot be restored from anywhere.

So **the double's PC/SC stack runs inside an unprivileged user and mount namespace, and the
guarantee is that no path to real hardware exists inside it.** The namespace shadows `/run`
with a tmpfs, so the host daemon is unreachable rather than merely unaddressed; it shadows
`/dev/bus/usb` and every `/dev/hidraw*` that exists, so a real token cannot be enumerated by
any transport; and the `pcscd` started inside it is given a reader configuration containing
only `vsmartcard-vpcd`'s entry and an empty hotplug drop directory, so the process has no
driver capable of speaking to a physical reader even if one were visible. A wrong command
inside that namespace is inert, not merely misaddressed, which is the property worth
building — the test suite's correctness stops being load-bearing for the safety of the
operator's key.

Shadowing raw USB matters independently of PC/SC: `ykman`'s OTP and FIDO transports bypass
`pcscd` entirely, so PC/SC isolation alone would still leave `ykman list` reaching the real
token.

**Considered:** a private socket and pid path for the test daemon, which is what isolation
by configuration would look like. It is not available — `pcsc-lite` 2.4.1 compiles
`/run/pcscd/pcscd.comm` in and no longer honours an environment override, so the path is
fixed for daemon and client alike.

**Considered:** rebuilding `pcscd` with a different `--enable-ipcdir`. Rejected: every
client's `libpcsclite` has to agree on that path, which means rebuilding the `oct` and
`ykman` closures to buy a weaker version of what a namespace gives for free, and the result
would still be an addressing guarantee rather than a reachability one.

**Considered:** a virtual machine or a container runtime. Rejected as heavier than the
isolation requires; the namespace is a few mounts and needs no daemon, no image, and no
privilege.

Shadowing the whole of `/run` rather than `/run/pcscd` alone is deliberate, and it is what
keeps this decision free of host configuration. A machine that does not run `pcscd` has no
`/run/pcscd` to shadow, and the mapped root inside a user namespace cannot create one, so
the narrower mount would make the harness depend on the host having been told to create a
directory. The runner instead owns the whole tmpfs and reconstructs the two entries a NixOS
process needs — the `/run/current-system` symlink and `/run/user/$UID` — which costs a
couple of lines and buys a harness that runs on any machine, including one with no smartcard
stack installed at all.

**Consequences:** tier two is not directly invocable. Every entry point goes through a
runner that establishes the namespace, and a test that bypasses the runner is a defect in
the same class as a test that talks to the network. The runner needs unprivileged user
namespaces; where they are unavailable, tier two reports itself unavailable and skips,
which is the same non-gating posture ADR-0052 already set for it — never a silent pass.
Because nothing inside the namespace can see a real token, the double also never needs to
model a serial number for the purpose of being told apart from one.
