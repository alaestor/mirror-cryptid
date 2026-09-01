# PGP's `proof` is subkey certification and per-purpose function, not a break-glass pairing

[ADR-0010](0010-proof-is-a-distinct-operation.md) made `proof` optional per plugin,
implemented "only where a plugin has a meaningful joint operation to prove", and
[artifact-model.md](../artifact-model.md#proof) then illustrated the rule with three
examples — age's round-trip qualifies, SSH's break-glass does not, "PGP has no break-glass
pairing to prove at all". That last clause hardened into a standing claim that PGP
implements nothing here, and it is wrong: it substitutes one *instance* of the criterion
for the criterion. **Break-glass pairing was never the test; a meaningful joint operation
was**, and PGP has one that age does not. A primary certifies its subkeys, and each subkey
is declared for a purpose it either performs or does not. Proving a PGP credential means
checking that the certification actually binds — that the subkey carries a valid signature
from the primary it claims — and that the subkey does the thing its `purpose` says (sign
and verify, encrypt and decrypt; authenticate too, in principle, though
[ADR-0077](0077-auts-functional-proof-is-deferred-not-built.md) defers that specific check
— no pinned tool sends `INTERNAL AUTHENTICATE` — until real demand for it, and binding
alone covers AUT until then). That is precisely the gap `proof`
exists for, and it is arguably sharper for PGP than for age, because card binding is a
multi-step operation with a silent failure mode: a subkey can be structurally present,
correctly declared, and listed on the token while being certified by the wrong primary or
landed on the wrong slot, all of which `verify` reports as healthy. **Considered:** leaving
the claim alone and treating PGP as proof-less, on the grounds that the plugin ships
without a `proof` and the sequencing works. Rejected — the sequencing is right for the
wrong reason, and a wrong reason recorded in a finalized doc gets reused as a premise. The
schedule does not change: `proof`'s core machinery still arrives with `age`, because
02-walking-skeleton's PGP scope is a lone certify-only primary and a credential with no
subkeys has no pairing of its own to check. A `proof` over one node against throwaway
material would only be asking whether `sq` works, which is `selftest`'s question and is
already answered there. What changes is the reason: the PGP plugin implements no `proof`
**yet**, because this segment mints nothing paired — not because PGP has nothing to prove.
The capability lands with the hardware segment that introduces card subkeys, and when it
does, ADR-0011's "generate, prove, then commit" gate applies to a PGP `apply` like any
other generative rule.
