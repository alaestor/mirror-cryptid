---
tags:
  - type/plan/task
  - scope/ssh
status: done
blocked-by: []
---

Commission the external research the grilling cannot answer from this tree.
[[plan/00-archive/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks]] flags `ssh-keygen`'s
key formats, agent behaviour, and the `-sk` surface as external-ecosystem questions, and
[[plan/README]]'s grilling-task convention sends those to a search agent rather than
guessing at them.

The prompt is written and sits beside this note at
[`research-ssh-ecosystem.md`](research-ssh-ecosystem.md). It covers five clusters: what
an OpenSSH key is on disk, whether `authorized_keys` is really just concatenation,
certificates versus bare keys for the independent revocability
[ADR-0008](../../docs/adr/0008-ssh-breakglass-for-independent-revocability.md) chose SSH
for, the `-sk`/FIDO2 surface, and recovery from stock tooling alone.

Two clusters serve later segments as well as this one. The `-sk` destructiveness question
and the virtual-authenticator survey feed [[plan/00-archive/07-hardware-simulation]], whose SSH row
is the one case jCardSim does not cover.

Runs in parallel with [[plan/00-archive/06-ssh-and-the-plugin-contract/01-split-the-plugin-files]];
neither blocks the other. Both should be back before the SSH attempt begins.

# Tasks
- [x] Run the commission; the agent's search budget is limited, so expect pointers rather
      than exhaustive answers
- [x] Land the JSON transcript where the grilling can read it
