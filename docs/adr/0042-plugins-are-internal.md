---
status: accepted
---

# Plugins are internal for 0.1

Cryptid ships its plugin executables and schema modules in one package. The CLI
uses the bundled executables rather than looking for plugins on `PATH`. There is
no third-party plugin loader, package builder, SDK, or stable wire API in 0.1.

Plugins still own their algorithms, recipes, and response semantics. They run as
subprocesses that exchange JSON on stdio, receive secrets through inherited file
descriptors, and declare an integer contract version in `describe`. Core refuses
unknown versions. Built-in plugins may share private helpers where doing so
prevents their behavior from drifting.

This supersedes ADR-0002's per-plugin packaging, ADR-0014's third-party
compatibility policy, and ADR-0018's prohibition on shared helpers. It keeps the
process boundary, version check, and conformance tests.
