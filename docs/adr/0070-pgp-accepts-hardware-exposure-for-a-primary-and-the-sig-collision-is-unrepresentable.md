# `pgp` accepts `hardware` exposure for a primary, and the SIG collision is unrepresentable

`plugin_pgp/scope.py` refuses any credential that is not an `offline` certification
primary, with the message "card subkeys and host material need hardware and are not built
yet". That is a not-yet, not a decision, and it has been read as one. **A certification
primary may be `hardware`-exposure, and sign / encrypt / authenticate subkeys may be minted
`offline` for later landing.** Both are policy choices `exposure` already exists to
express, and refusing them would be cryptid deciding an operator's threat model for them,
which [ADR-0003](0003-rules-forbid-policy-branching.md) forbids.

An on-card primary is not exotic: `oct admin generate` produces exactly that -- a
certification-capable primary in the OpenPGP applet's SIG slot, plus a certificate. Minting
subkeys into the vault is what gives `copy-to-card` material to stage; without it the recipe
is published and unimplementable, which is the state the plugin is in today.

`scope.py`'s refusal narrows rather than disappears. A *primary* is still certification-only:
a primary that also signs is a different credential wearing the same name, and the schema has
`purpose` to say which one is meant.

## The SIG slot holds one key, and that is an evaluation-time refusal

The OpenPGP applet has three slots -- SIG, DEC, AUT -- and a certification primary occupies
SIG. So "primary landed on device D" and "a `sign`-purpose subkey landed on device D" are
mutually exclusive, and the schema refuses the pair at **evaluation**, beside the
at-most-one-`generate-on-card`-per-credential refusal
[ADR-0064](0064-a-landing-is-a-first-class-artifact.md)'s implementation already carries,
with the remedy named in the message.

Evaluation rather than run time, because of what `oct` does. `oct admin generate` mints SIG
**unconditionally on every invocation** -- there is no flag that skips it, confirmed against
`openpgp-card`'s own source. Generating a DEC subkey on a card that holds the primary would
therefore remint the primary as a side effect and destroy the sole certifier. Reporting that
as `destructive` and letting the operator confirm it
([ADR-0062](0062-a-plugin-reports-destructiveness-rather-than-core-inferring-it.md)) is not
sufficient: destroying the one key that can certify every future subkey is not a step anyone
should be *offered*, it is a state that should not be expressible.

## A sole certifier is a finding, not a requirement

A `hardware` primary that exists nowhere else means a lost or reset token ends the identity:
no new subkey can ever be certified under it. Cryptid **reports** that and does not refuse
it. `verify` emits a finding -- this credential's only copy is on one token -- and the
operator sets what that finding is worth, per
[ADR-0036](0036-verify-severity-is-an-operator-setting-not-a-property-of-a-finding.md).

**Considered:** requiring a vault-resident break-glass for a `hardware` primary. Rejected:
it would reintroduce the implicit break-glass rule this project already examined and threw
out -- `meta.recovery = "breakglass"` conjuring a second credential, and break-glass
credentials joining groups implicitly, both recorded as "now the wrong call" in
[principles.md](../principles.md). Break-glass is one operator's convention, declared
explicitly like any other credential; it is not cryptid's structure. **Considered:** saying
nothing at all about a sole certifier. Rejected -- it is a fact cryptid is uniquely placed
to notice, and noticing without deciding is exactly what a finding is for.
