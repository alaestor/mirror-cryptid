# Judgment follows scope: core judges only what core declares

[ADR-0024](0024-algorithm-is-a-mandatory-shared-base-field.md) made `algorithm` a mandatory
field of the shared credential base on the grounds that core compares it — for a group's
`policy.mutually-encryptable`, and for the declared-against-observed diff `verify` performs.
That reasoning had the arrow backwards: core compared it *because* it was in the base, and
being in the base was justified by the comparison. Under
[ADR-0037](0037-plugin-options-nest-under-config.md)'s predicate the question is who
consumes a field, and the honest answer for `algorithm` is that only the owning plugin can
interpret it. Equality across two curve names is not compatibility; it is a coincidence of
spelling that happens to be right for the one plugin that exists. `algorithm` and `expiry`
therefore both move into `config`, and ADR-0024 is superseded.

The rule this establishes is that **judgment follows scope**: core judges what core
declares, and a plugin judges what it declares. Core keeps the *option*
`groups.policy.mutually-encryptable`, because how strict a group must be is the operator's
policy in core's vocabulary, and the plugin's own `schema` module supplies the enforcement —
it already receives every credential and already contributes assertions, so the check stays
an evaluation-time refusal and needs no new machinery. `verify`'s `algorithm_agrees` and
`expiry_is_not_imminent` move into the plugin as `Finding`s, which is the channel
[ADR-0036](0036-verify-severity-is-an-operator-setting-not-a-property-of-a-finding.md)
already requires for anything a plugin has an opinion about. Core's shared `facts`
vocabulary shrinks to `exists` alone, which stays core's because `class` and artifact paths
are core's.

Expiry is worth naming precisely, because it is the case most easily mistaken for core's
business. An expiry is a property of the certificate itself, enforced by every consumer that
reads the key, and cryptid enforces it through no mechanism of its own; all cryptid offers is
a linting-shaped diagnostic. Rotation cadence is the opposite thing — an operator's policy
expression, cryptid's own vocabulary, and enforced by nothing at all unless the operator
chooses to bind them, which they can do by setting an expiry to match the cadence and
turning on `warnings-as-errors`. Giving them ways to express that is the whole job.
**Considered:** keeping core's declared-against-observed diff as a check on the plugin,
since a plugin that both observes and judges is unaudited. Rejected on scope — core cannot
audit a claim in a vocabulary it does not read — though it is why `exists` stays core's:
where the declaration is core's, the separation is real and worth keeping.
