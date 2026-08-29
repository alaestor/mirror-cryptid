# The hardware double may depend on a real crypto library

[ADR-0072](0072-the-double-implements-p-256-and-never-handles-real-material.md) rejected
relaxing the double's `dependencies = []` posture and chose hand-rolled, non-constant-time
P-256 point arithmetic instead, "because the benefit is small for code that signs nothing
real." That tradeoff is wrong, and the operator reversed it directly rather than let it
stand as a premise for further work: re-implementing 3DES by hand (`des.py`, written for
[[plan/07-hardware-simulation/05-the-applet-responder]] because no stdlib module offers it)
already should have been the signal. A security-key simulator is exactly the kind of
component complex enough to warrant a real dependency -- the alternative is a growing pile
of hand-rolled cryptographic primitives whose only justification for existing is a
zero-dependency rule that was never load-bearing for what the double actually needs to be
trustworthy.

**Decision**: `hardware-double/` may depend on a vetted crypto library (`cryptography`, via
nixpkgs' `python3Packages.cryptography`) for key generation and signing. This applies only
to `hardware-double/`; `dependencies = []` is unchanged for `src/cryptid/` itself -- that
rule was never about the double, and this ADR does not touch it. `des.py`'s hand-rolled
3DES is grandfathered (it works, and rewriting it to use the dependency is not owed by this
ADR), but no *new* hand-rolled primitive should be written where the dependency already
covers it -- notably ADR-0072's own P-256/ECDSA task
([[plan/07-hardware-simulation/08-the-piv-responder-generates-keys]]) and OpenPGP GENERATE's
Curve25519/Ed25519 keypair
([[plan/09-hardware-credentials/03-pgp-on-the-openpgp-applet]]'s certification item), both
of which should now use the library directly rather than point arithmetic written from a
spec PDF and unverifiable against reference test vectors offline.

ADR-0072's guardrails are **not** superseded and still apply in full, because they were
never about the arithmetic being hand-rolled -- they were about scope and trust:

- The dependency lives only under `hardware-double/`, and is never importable from
  `src/cryptid/`.
- The double's docstrings still say plainly that keys it produces belong to a simulated
  card that exists for the length of one test, and must never be confused for real
  material.
- Using a real library changes nothing about ADR-0052's layering or ADR-0063's isolation --
  the double is still never on a path real hardware could reach.

What *does* change: the constant-time/side-channel caveat ADR-0072 asked every hand-rolled
implementation to carry is no longer the relevant risk once the arithmetic comes from a
real library instead of being written for this repository. A future hand-rolled primitive
still needs that caveat and the same justification ADR-0072 gave; this ADR does not
pre-authorize hand-rolling anything the dependency already provides.

**Considered:** leaving ADR-0072 as written and treating this as a one-off exception for
whichever task needed it next. Rejected -- the reasoning in ADR-0072 that led to the
rejection of a dependency was general, not scoped to P-256 alone, and would have applied
identically to Ed25519/X25519 for OpenPGP; leaving it standing would keep steering future
work toward hand-rolled arithmetic for the same wrong reason.
