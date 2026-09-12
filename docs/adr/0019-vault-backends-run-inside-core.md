---
status: accepted
---

# A vault backend runs inside core, where a plugin runs as a subprocess

A plugin is a subprocess speaking JSON on stdio and is deliberately language-neutral, while a vault backend is a Python module inside core, selected by name. The unlock passphrase decides it: an in-process backend hands the passphrase straight from the prompt to `cryptsetup`'s stdin, where a subprocess boundary would force it through argv, the environment, or a purpose-built pipe. The cost is that a third-party vault backend cannot exist without patching core, and that is the seam to revisit if one is ever wanted.
