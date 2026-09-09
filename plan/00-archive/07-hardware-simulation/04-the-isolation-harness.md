---
tags:
  - type/plan/task
  - scope/yubikey
  - scope/nix
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/03-the-applet-rig]]"
---

Tier two drives the real pinned `oct` and `ykman`, and the subset it drives is the
destructive one -- `ykman piv reset`, `oct system factory-reset`. It runs on machines with
a real token plugged in and a system `pcscd` already serving `gpg-agent` for git signing.
This task builds the thing that makes that combination safe, and it comes first: the
guardrail lands before the code that could need it, so no window exists in which a test can
be written against real hardware by accident.

The property is reachability, not addressing.
[[docs/adr/0063-a-hardware-double-is-isolated-by-namespace-not-by-addressing|ADR-0063]]
owns the reasoning -- naming the virtual reader in each invocation fails open, and
`ykman`'s OTP and FIDO transports take no reader argument at all.

> [!CAUTION]
> Nothing in tier two runs outside this harness. A test that invokes `oct` or `ykman`
> directly is a defect in the same class as a test that reaches the network, and the review
> question is not "does it name the right reader" but "does it go through the runner".

The mechanism is verified working, unprivileged, on the author's machine:

```sh
unshare -rm --propagation private sh -c '
  mount -t tmpfs none /run                # the host daemon becomes unreachable
  mkdir -p /run/pcscd /run/user/$UID      # ours now, so the socket has somewhere to land
  ln -s $(readlink -f /run/current-system) /run/current-system
  mount -t tmpfs none /dev/bus/usb        # libusb enumerates nothing
  for h in /dev/hidraw*; do mount --bind /dev/null "$h"; done
  export PCSCLITE_HP_DROPDIR=<empty dir>  # no CCID driver is loadable
  pcscd -f -i --disable-polkit -c <dir holding only vsmartcard-vpcd reader.conf.d/vpcd>
'
```

Two details that are load-bearing rather than incidental. **The whole of `/run` is
shadowed, not `/run/pcscd`**: a machine that does not run `pcscd` has no such directory,
and mapped root inside the namespace cannot create one, so the narrow mount would make the
harness depend on host configuration -- see ADR-0063. Reconstructing `/run/current-system`
matters because that is where a NixOS `$PATH` points; a runner built by Nix refers to store
paths directly and does not care, but anything it spawns does. **The `/dev` mounts are
conditional on the paths existing**: a machine with no USB passthrough has neither
`/dev/bus/usb` nor a `/dev/hidraw*`, and that is the harness having less to hide, not an
error.

`pcscd` comes up holding only `Virtual PCD`, `libifdvpcd.so` loaded, `vpcd` listening on
TCP 35963/35964, and the host's `/run/pcscd` untouched. Only `libifdvpcd.so` and
`etc/reader.conf.d/vpcd` are consumed from the `vsmartcard-vpcd` derivation; `vicc`, the
Python virtual-ICC framework it also ships, is not a dependency -- see
[[plan/00-archive/07-hardware-simulation/06-the-virtual-reader]].

> [!NOTE]
> The harness imports nothing from cryptid and speaks none of cryptid's vocabulary --
> readers, cards, and APDUs, nothing else. It lives in the double's own top-level directory
> and is exposed as its own flake output, so extracting it later is a folder deletion and a
> few lines of `flake.nix`. See [[plan/00-archive/07-hardware-simulation/README]].

# Tasks
- [x] Build the runner: user and mount namespace, `/run/pcscd`, `/dev/bus/usb`, and every
      `/dev/hidraw*` shadowed, an unprivileged `pcscd` with a vpcd-only reader
      configuration and an empty hotplug drop directory
- [x] Prove the isolation rather than asserting it: a self-test that the host daemon is
      unreachable from inside, that the only reader present is the virtual one, and that a
      token-enumerating command finds nothing while the double is not running
- [x] Report an unavailable harness as a recorded skip, never a pass -- no unprivileged
      user namespaces is the case that matters
- [x] Expose the runner as a flake output and a dev-shell entry, so every later entry point
      has exactly one way in
- [x] Keep the harness free of cryptid's vocabulary and imports

# Outcome

Built as `hardware-double/`, its own top-level directory and flake-parts module, wired into
the generated `flake.nix` by the single import in `modules/core/hardware-double.nix` --
that file is the entire coupling point; deleting the directory and that import is the whole
of extracting it later.

`hardware-double-harness` (`packages`/`apps`, and in `devShells.hardware-double`) is a
two-stage script: `run.sh` probes for unprivileged user namespaces and exits `77` if
they're unavailable -- a recorded skip, not a pass -- then unshares user and mount and
hands off to `isolate.sh`, which shadows `/run`, `/dev/bus/usb`, and every `/dev/hidraw*`
that exists, reconstructs `/run/current-system` and `/run/user/$UID`, starts a `pcscd`
scoped to a reader-conf directory holding only `vsmartcard-vpcd`'s entry and an empty
hotplug drop directory, and then runs the caller's command. Only `libifdvpcd.so` and
`etc/reader.conf.d/vpcd` are consumed from `vsmartcard-vpcd`; `vicc` is not a dependency of
anything here.

`hardware-double-self-test` proves the isolation rather than asserting it: with
`HARNESS_START_PCSCD=0` it shows a token-enumerating command finding nothing -- there is no
daemon on the other end of the socket at all, host's included -- and with the double
running it shows `opensc-tool --list-readers` naming only "Virtual PCD" (vpcd's config
exposes two slots of that one reader, not two readers). `nix run .#hardware-double-harness`
and `nix run .#hardware-double-self-test` both work; `nix flake check` passes with the new
outputs in place.
