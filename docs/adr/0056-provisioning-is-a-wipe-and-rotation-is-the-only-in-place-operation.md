# Provisioning is a wipe, and rotation is the only in-place operation

A declarative model invites a convergence engine: read the applet's current policy, diff it
against the declaration, and change the fields that differ. For a smart card that engine
cannot be written honestly. Which fields are freely changeable is a vendor-and-firmware
table nobody can hold accurately — on PIV a key's touch policy cannot change after
generation, and `ykman openpgp access set-retries` is reported to reset the PINs to
defaults as a side effect on some firmware. A table like that inside cryptid is also the
policy branching [ADR-0003](../.old/adr/0003-rules-forbid-policy-branching.md) forbids.

So **provisioning is a wipe**. `apply` on a declared applet resets it and configures it from
stock; there is no in-place fixup path for a policy field, ever. The provisioning unit is
the applet, which closes the question of provisioning part of an applet: there is no such
operation. Where the declaration has drifted from a provisioned applet, `plan` says "reset
the OpenPGP applet, destroying what is on it" and the operator agrees to that or does not.
Changing a touch policy on a provisioned token costs the keys on that applet — which is
true of the hardware whatever cryptid does, and better said out loud than discovered.

This also makes partial failure tractable. The token is outside
[ADR-0011](0011-irreversible-operations-commit-atomically.md)'s atomic commit, so a reset
that succeeds followed by a PIN-set that fails leaves a device in a state no generation
describes. Because provisioning starts from a reset and never converges, re-running is
always well-defined: `probe` need only distinguish stock from provisioned, not reconstruct
a partial state. On failure cryptid commits nothing and reports what it had already done to
the token.

One ordering constraint makes that safe, and it is not optional. **The minted secret is
persisted before it is applied to the token.** The recoverable failure is a secret cryptid
holds that the token has not accepted; the unrecoverable one is a PIN live on a token that
cryptid failed to record, and the ordering is what makes the second unreachable.

## Rotation is the exception, and it is a different axis

Policy fields *drift*; secrets *age*. Rotating an OpenPGP admin PIN is non-destructive and
universally supported, and a wipe would be catastrophic there — destroying the card subkeys
to change a passphrase. Rotation is therefore in-place: a new generation of the device-secret
artifact, applied with the PIN-change command, applet contents untouched.

Both are `apply`. `plan` says which one a step is, and the two are never mixed in a single
step. Old generations keep their now-stale PINs, because non-destructive bookkeeping is the
model's rule and a botched rotation has to be survivable; only the current generation is
materialized, so a stale value sits in a generation directory rather than in the file the
operator reads, and existing garbage collection handles it like anything else.

**Considered:** a convergence engine with a per-field reset-required table, reported through
`plan`. Rejected — the table is unknowable, firmware-dependent, and would make cryptid's
correctness a function of how current its vendor trivia is. A model that always resets is
one the operator can reason about without knowing any of it.
