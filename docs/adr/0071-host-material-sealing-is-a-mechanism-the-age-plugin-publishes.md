# Host-material sealing is a mechanism the `age` plugin publishes

Whether re-encrypting private material for delivery to a host -- an agenix-style rekey --
belongs to cryptid or to an external tool has been deferred three times
([schema.md](../schema.md#open-questions), [plugins.md](../plugins.md),
[state.md](../state.md)). It belongs to cryptid, as **`age-encrypt`: a mechanism the `age`
credential plugin publishes**, shipped in the v0.1.0 plugin set.

Two decisions, and only the first was ever in doubt.

## It stays inside cryptid

The operation needs the opened vault's `secret`-class material. An external tool doing it
needs either direct vault access -- a containment break -- or cryptid handing out raw
private material. Neither is acceptable, so the single step that moves a private key out of
the vault would otherwise be the only step cryptid cannot plan, prove, or version, which
contradicts the premise the rest of the model is built on. Once produced, a sealed secret is
an artifact with declared inputs like any other
([ADR-0034](0034-artifacts-are-outputs-with-declared-inputs.md)), generation-numbered,
garbage-collected, and recoverable on the same terms.

**Considered:** an external tool consuming cryptid's exported material. Rejected above.
**Considered:** reserving the schema surface and deferring past v0.1.0. Rejected because
v0.1.0's acceptance criterion is an operator's real protocol running end to end, and that
protocol seals a signing subkey under age encryption -- a reserved-but-empty surface
provisions nothing.

## The plugin that owns the format owns operations on it

An earlier version of this ADR made sealing a standalone `mechanism`-kind plugin package,
under the name `rekey`. Both were wrong.

The name collided: `rekey` is already the vault backend's verb for changing the unlock
passphrase without touching contents ([ADR-0014](0014-vault-backend-is-a-pluggable-interface.md)),
and two unrelated operations under one word is the ambiguity `CONTEXT.md` exists to prevent.
The borrowed word came from agenix, where `--rekey` names the *sweep* that re-encrypts every
secret when the recipient list changes -- and that sweep does not exist here, because
[ADR-0034](0034-artifacts-are-outputs-with-declared-inputs.md)'s declared inputs already make
the blob stale and [ADR-0045](0045-apply-re-derives-the-downstream-closure.md) already
re-derives it. What was left for the word to name is the transformation itself, which "rekey"
describes worst. `age-encrypt` names it exactly.

The package was wrong for a stronger reason. Encrypting to age recipients, in age's
vocabulary, using age's tooling, is age's operation. Splitting "mint an age key" and "encrypt
with age" across two packages means two things that must agree on the `rage` version, the
armor convention, and how a recipient is spelled -- with no mechanism to keep them agreeing.
Credential plugins exist as a kind precisely because each owns its format end to end
([plugins.md](../plugins.md#credential-plugins--the-unusual-case)); an operation over that
format is not an exception to that ownership.

So the rule: **a mechanism is published by the plugin that owns the format it operates on,
and is named `<plugin>-<mechanism>`. Where no format owns it, the mechanism is a plugin in
its own right and takes a bare name.** `age-encrypt` and `pgp-paperkey` are owned;
`qrencode`, which encodes arbitrary bytes and knows no format, is its own plugin. The test
is the tool's own scope, not convenience: paperkey parses OpenPGP secret-key packets and
cannot consume an SSH or PEM key, so `pgp` owns it; `qrencode` would be owned by nothing.
Core publishing an unscoped mechanism -- something purely OS-level -- stays available and is
not needed yet.

The consequence for [plugins.md](../plugins.md#three-plugin-kinds)'s three kinds is that they
partition *capabilities*, not packages: one package may publish a credential type and
mechanisms over its format. That is the more accurate model, and it is what makes the
`mechanism` kind load-bearing without a package existing to carry it.

**Considered:** keeping the standalone package and naming it `cryptid-plugin-age-encrypt`,
on the grounds that plugin kinds should not mix in one package. Rejected: the kinds describe
what a plugin can do, and the version-agreement problem is real while the purity is not.

## Two consequences worth stating

**Randomised ciphertext is still reproducible.** Age encryption is randomised, so re-sealing
never reproduces bytes. It is nonetheless reproducible in
[ADR-0035](0035-garbage-collection-keys-off-reproducibility-not-class.md)'s sense: every
input can still be read, so the artifact can be made again. GC treats it accordingly. The
distinction that matters is "can this be made again", never "will the bytes match".

**Currency is judged by inputs, never bytes.** For the same reason, `state.md`'s
commit-no-generation-on-identical-bytes rule cannot decide whether a sealed artifact is
current. Its inputs' generations decide, which is the package-like model the artifact graph
already is: identical inputs mean an identical artifact by definition.
