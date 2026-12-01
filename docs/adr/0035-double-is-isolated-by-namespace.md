---
status: accepted
---

# A hardware double is isolated by namespace, not by addressing

Naming the virtual reader in each invocation holds only if every invocation is written correctly, which is not a property destructive rehearsal should rest on. The double's PC/SC stack runs in unprivileged user, mount, network, and PID namespaces. It uses private `/run`, `/dev`, and `/sys` mount points, binds only basic character devices, and configures `pcscd` with only a virtual reader driver. This keeps newly plugged-in tokens hidden as well. Each run has its own loopback interface and can use the same reader port; stopping the harness also terminates its namespaced processes. Where user namespaces are unavailable, the harness reports a skip rather than passing silently.
