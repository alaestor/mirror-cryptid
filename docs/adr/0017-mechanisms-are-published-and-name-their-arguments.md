---
status: accepted
---

# A mechanism is published in a menu and names its own arguments

A mechanism named in `outputs.<name>.mechanism` is checked against the published menu at evaluation, so naming one that no installed plugin publishes is refused there rather than discovered when `apply` cannot dispatch. The mechanism names its arguments in a `config` block layered by the publishing plugin, and `inputs` is derived from that config rather than authored, because a positional list cannot say which entry is the private material and which is the recipient set. Naming the roles makes a reordering that silently retargets a private key unrepresentable.
