# Garbage collection keys off reproducibility, not confidentiality class

`state.md`'s garbage-collection invariant let GC prune `public` artifacts without
confirmation on the stated grounds that they "remain freely regenerable", reserving
confirmation for `secret` material. That inference is wrong in both directions: an imported
tool keystore is `secret` and rebuilds from vault key material on demand, while a declared
revocation certificate is `public` and cannot be rebuilt once the key it revokes is gone —
which is the exact circumstance it was created for. Under the old rule GC could silently
delete the operator's only remaining means of retiring an identity. Confidentiality class
was serving as a proxy for "produced from an input that cannot be read again", and it is a
bad proxy.

GC therefore tests reproducibility directly, per
[ADR-0034](0034-artifacts-are-outputs-with-declared-inputs.md): an artifact may be pruned
without confirmation exactly when every input it was produced from can still be read at the
moment it would need rebuilding, and everything else requires an explicit confirmed
operation. This needs no new schema field — the inputs are already declared — and it
subsumes the old invariant, since key material's entropy input is unreadable by definition
and so stays protected. We considered simply dropping the without-confirmation fast path and
confirming every prune, which would also have been safe, but it would have made routine
cache cleanup interactive and left the false premise about class unexamined rather than
corrected.

The rule deliberately says nothing about whether an artifact *ought* to exist. Cryptid does
not warn that a revocation certificate is missing, because deciding one is wanted is the
operator's policy judgement under `principles.md`'s "rules may resolve, not decide"; it only
declines to destroy one that was declared and produced.
