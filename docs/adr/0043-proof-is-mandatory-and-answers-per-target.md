# `proof` is a mandatory verb whose answer is per target and tri-state

[ADR-0010](0010-proof-is-a-distinct-operation.md) made `proof` optional per plugin, and
[plugins.md](../plugins.md) settled applicability by absence: "presence of the capability is
what determines applicability — no separate opt-in flag." That held while `proof` was
designed and unbuilt. It stops holding the moment core has to call one, for two reasons.
Core cannot distinguish a plugin declining from a plugin broken: both are an executable
exiting non-zero, and reading intent out of an exit code is an out-of-band channel beside a
wire protocol that already has somewhere to put it. And applicability is not a property of
a plugin at all — it is a property of a target. `age` proves an encryption group and has
nothing to say about a group of signing keys; `pgp` proves a certified subkey and has
nothing to say about a lone certify-only primary.

So `proof` joins `probe` and `recover` as a verb every plugin implements, following
[ADR-0032](0032-recover-is-a-mandatory-plugin-verb.md)'s precedent, and the answer carries a
`result` of `proved`, `failed`, or `not-applicable` with a reason. Declining becomes
something a plugin *says* about a specific target rather than something core infers from a
missing implementation, which puts it in `plan` output, in `explain`, and in reach of the
conformance harness. `not-applicable` is not a failure and does not fail an invocation.

This amends ADR-0010's "optional per plugin" clause and nothing else in it. `proof` is still
optional in the sense that matters — a plugin may answer `not-applicable` for every target
it is ever handed, and the `pgp` plugin does exactly that today — but the option is exercised
in the answer rather than in the packaging.

**Considered:** a verb list on `describe`, so core knows before calling. Rejected — it makes
the plugin declare capability twice, once as a list and once by behaving accordingly, and
the list is the copy that can be wrong. It also cannot express per-target applicability,
which is the part that actually varies.
