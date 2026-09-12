# A landing's origin is a recipe; its discoverability is a parameter

Two things about a landing look alike and are not. **Origin** is where the private material
came into being. **Discoverability** is whether the token alone can produce the reference to
a key it holds. They belong in different places for reasons the tools make plain.

## Origin is a recipe

`oct` can both generate a key on the card and import one onto it, and which of the two an
operator wants is a policy choice cryptid must let them express: a subkey that never existed
off the token cannot be recovered or deployed twice, and a subkey copied from the vault can
be both. Neither answer is right in general.

So `pgp` publishes two recipes — `generate-on-card` and `copy-to-card` — and the operator
selects one. This is [ADR-0003](0003-rules-forbid-policy-branching.md) being kept honest the
way [ADR-0048](0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md) intends:
naming the recipe in schema supplies a decision that would otherwise be a branch inside one
implementation. It is also what a recipe is *for*, since the two consume genuinely different
inputs — `generate-on-card` takes entropy and a hardware event, `copy-to-card` takes an
existing vault credential and a hardware event — and produce different recovery stories.

`age` and `ssh` publish only `generate-on-card`, but for two different reasons. For `ssh` it
is a fact about the applet: FIDO2 cannot import at all. For `age` it is a fact about the
tool: PIV itself imports perfectly well (`ykman piv keys import` writes a chosen private key
into a slot), but `age-plugin-yubikey` exposes no such operation, so a `copy-to-card` recipe
would have nothing to call.

**`copy-to-card` never destroys the vault copy.** The material is staged and written to the
token; the credential it came from is untouched, exactly as no other generative operation
deletes vault material. That is also the mechanism for deploying one credential onto a
second or third token.

**Choosing `copy-to-card` is choosing a weaker credential**, in the way
[protocol.md](../protocol.md)'s backup rule already describes: a credential in two places has
confidentiality `min(place₁, place₂)`. Its `exposure` is therefore `offline`, not `hardware`,
and it is declared so. The trade buys recoverability and multi-token deployment, and it costs
the guarantee that the material never existed off the token.

**Considered:** a `config.origin = "on-card" | "imported"` field with one recipe branching on
it. Rejected — that is the branch, written in a field instead of an `if`, and it hides two
different input sets and two different `recover` outputs behind one name.

## Discoverability is a parameter

`ssh-keygen -O resident` stores the credential handle on the authenticator, so
`ssh-keygen -K` can retrieve it later. Without it, the handle exists only in the stub file on
disk, and losing that file makes the key unreachable **even with the token in hand**. That is
load-bearing enough to be declared rather than assumed, and it is a choice only for FIDO2:
`oct status` reports every OpenPGP slot, and `age-plugin-yubikey` scans the twenty PIV retired
slots for compatible keys, so both are always discoverable.

It is not a recipe. Same inputs, same outputs, same proof — it changes a flag on the
generating command and changes what recovery is possible, which makes it the same kind of
thing `algorithm` is. It lives in the `ssh` landing's `config` as `discoverable`, with no
default, and `recover` reads it: a non-discoverable landing's instructions must say that the
stub is the only copy of the handle.
