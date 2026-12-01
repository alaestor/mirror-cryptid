---
status: superseded by ADR-0042
---

# No shared plugin library

Only `cli.py` and `errors.py` are identical across plugins modulo the plugin's own name, and the rest is structurally parallel but textually different, which is not duplication a library can absorb. What makes plugins agree is the conformance harness rather than shared code, and a library would make cryptid's own plugins agree by construction while doing nothing for a third-party author. Whether each plugin becomes its own top-level package stays closed until such a library is warranted.
