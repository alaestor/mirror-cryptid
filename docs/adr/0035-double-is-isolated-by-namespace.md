---
status: accepted
---

# A hardware double is isolated by namespace, not by addressing

Naming the virtual reader in each invocation holds only if every invocation is written correctly, which is not a property destructive rehearsal should rest on. The double's PC/SC stack runs inside an unprivileged user and mount namespace that shadows `/run` with a tmpfs, shadows `/dev/bus/usb` and every `/dev/hidraw*`, and configures `pcscd` with only a virtual reader driver, so no path to real hardware exists inside it at all. A wrong command there is inert rather than merely misaddressed, and where user namespaces are unavailable the harness reports itself unavailable and skips rather than passing silently.
