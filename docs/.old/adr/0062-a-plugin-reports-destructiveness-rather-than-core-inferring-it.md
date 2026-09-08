# A plugin reports destructiveness rather than core inferring it

Provisioning an applet is a wipe and rotating its PINs is not
([ADR-0056](0056-provisioning-is-a-wipe-and-rotation-is-the-only-in-place-operation.md)),
and core has to tell the two apart: a reset is announced with the credential names it
endangers ([ADR-0055](0055-cryptid-touches-only-the-applets-it-was-told-to-touch.md)), and
the operator answering a confirmation prompt should be answering the right question. Until
now the only signal was `plan`'s English summary — "reset the OpenPGP applet, destroying
what is on it" versus "rotate" — which is prose written for a human, not a fact core may
branch on.

So **an action carries a `destructive` boolean, set by the plugin**. Absent means not
destructive. It is a new field on the existing action shape rather than a third value of
`kind`, because a reset is *both* generative and destructive and one field cannot carry
both without losing whichever it does not say — core's irrecoverability prompt reads
`generative` and would stop seeing it.

The plugin reports it because the plugin is the only thing that knows. This is the same
argument [ADR-0031](../.old/adr/0031-printed-commands-come-from-the-plugin-not-from-core.md) makes about printed
commands: a fact derived in two places is a fact that can disagree in two places, and the
copy in core would be the one nobody notices going stale.

**Considered:** core inferring it, by reading the on-file role set itself and re-deriving
the reset-versus-rotation classification `plugin_yubikey` already computes. Rejected — it
duplicates a plugin's own judgement in core, against artifacts the plugin owns, and it
generalises to nothing: the next destructive plugin would need core to learn its state
model too, which is the hub behaviour [plugins.md](../plugins.md) forbids.

**Considered:** triggering on target kind alone, so every `deviceSecrets` apply is
announced as destructive. Rejected — it over-warns on rotation, which ADR-0056 calls
explicitly non-destructive, and a wipe warning that fires on routine PIN changes is one the
operator learns to click through.

**Considered:** bumping the plugin contract version
([ADR-0047](0047-the-plugin-contract-is-small-and-versioned-by-an-integer.md)), so that
silence means "answered no" rather than "was never asked". Rejected for now: cryptid is
pre-alpha at 0.0.0 and there is no plugin deployed anywhere that could have missed the
question, so the bump would buy a guarantee about a population that does not exist. If a
third-party plugin ships before 1.0, this is the first thing to revisit.

The reporting direction has a corollary that is not optional, and it lives in
[plugins.md](../plugins.md#what-plan-may-say-and-in-which-direction-it-may-be-wrong): `plan`
may overstate the work it would do and must never understate it, and it may never overstate
*destruction*. A plugin that cannot tell whether a step is destructive — `plugin_yubikey`
with the vault shut, unable to read which roles are provisioned — refuses rather than
guessing, because the pessimistic guess is a wipe the operator would be asked to agree to.
