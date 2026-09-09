---
tags:
  - type/plan/segment
  - scope/ssh
  - scope/core
blocked-by:
  - "[[plan/05-age-and-joint-operations]]"
---

The third plugin, and the moment the plugin contract stops being an internal Python
convention and becomes a written specification.

[`docs/plugins.md`](../../docs/plugins.md) and [[plan/README]] both put the extraction
exactly here, and for the same reason: two plugins share a shape by accident, three share
one by necessity. `pgp` and `age` are both "mint key material into a box under
`<class>/<type>/<name>/<generation>/`". SSH is where that stops being obviously true --
`authorized_keys` is a derived artifact whose *consumers* are hosts rather than cryptid,
an SSH key's public half is a one-line string rather than a file format, and
[ADR-0008](../../docs/adr/0008-ssh-breakglass-for-independent-revocability.md) makes SSH
the break-glass case with its own revocability story.

Two deliverables, in order:

1. **The `ssh` plugin**, written concretely like the two before it.
2. **The conformance harness**: point it at any plugin executable, and passing is what
   conformant means. [[plan/README]]'s "On specification" section owns the reasoning --
   this is the one planned specification in the project, it is a wire protocol between
   independently-versioned executables, and a third-party author can read neither `docs/`
   nor cryptid's Python. Prose beside the harness, not instead of it.

The harness is also the gate every later plugin passes through, including the hardware
work in [[plan/00-archive/09-hardware-credentials]]. Writing it before the hardware segments means
the per-applet landing mechanics get to fight a contract that already exists rather than
inventing one under pressure.

Software-only again. FIDO2 resident keys (`ssh-keygen -sk`) are hardware and belong to
[[plan/00-archive/09-hardware-credentials]].

# Associated Tasks

%% LANDMARK %%
