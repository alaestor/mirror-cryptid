# Host-material rekeying is a first-party mechanism plugin

Whether re-encrypting private material for delivery to a host -- an agenix-style rekey --
belongs to cryptid or to an external tool has been deferred three times
([schema.md](../schema.md#open-questions), [plugins.md](../plugins.md),
[state.md](../state.md)). It is **a first-party mechanism plugin**, shipped in the v0.1.0
plugin set.

`plugins.md` had already done the reasoning and stopped short of the decision: rekeying fits
the mechanism shape exactly -- secret material plus a target public key in, a new rekeyed
secret out -- and mechanism is the one plugin kind licensed to touch `secret`-class material
outside its own credential type, which is precisely what this operation is. The alternative
is that the single step which moves a private key out of the vault is the only step cryptid
cannot plan, prove, or version, which contradicts the premise the rest of the model is built
on. Once produced, a rekeyed secret is an artifact with declared inputs like any other
([ADR-0034](0034-artifacts-are-outputs-with-declared-inputs.md)) and is generation-numbered,
garbage-collected, and recoverable on the same terms.

This makes the `mechanism` kind load-bearing for the first time, which has a prerequisite
core owes: `outputs` are declared in the schema today but `manifest.resolve()` refuses to
hand one back, so no mechanism is dispatchable. Core builds that surface before the plugin
needs it, exactly as `landings` were built before any of the three credential plugins filled
them in -- one plugin needing an entity first does not make core's entity that plugin's
property.

**Considered:** an external tool consuming cryptid's exported material. Rejected above.
**Considered:** reserving the schema surface and deferring the plugin past v0.1.0. Rejected
because v0.1.0's acceptance criterion is an operator's real protocol running end to end, and
that protocol includes a signing subkey delivered to a host under age encryption -- a
reserved-but-empty surface does not provision anything.
