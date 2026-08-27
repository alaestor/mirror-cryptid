# A PIN requirement names a device secret and a role, and says which value it wants

`requires:` gained `pin:` the moment a credential plugin needed a card's admin PIN, and
[ADR-0054](0054-applet-provisioning-is-declared-by-presence.md) settled that core resolves
it during the same precheck that already fails before any mutation. It did not settle what
the requirement *says*, and the obvious spelling — `pin: admin`, the one
[plugins.md](../plugins.md)'s own example uses — turns out to be two different bugs.

The first is aliasing. `Budget` unions requirements across every resolved target and dedups
them by their text, so two devices that both provision an `admin` PIN collapse into one
entry: one prompt, one cached value, silently handed to both. The second is delivery. A
secret reaches a plugin under a name in the request's `secrets` map, and `admin` is not a
name that survives an invocation touching two tokens.

**A PIN requirement's value is `<device secret>.<role>`** — the name the evaluator already
derived for the per-applet device secret
([ADR-0057](0057-device-secrets-are-per-applet-with-a-derived-per-device-materialization.md)),
plus the role inside it: `pin: yubikey-primary.openpgp.admin`. Core splits the last segment
off and matches the rest against the `deviceSecrets` namespace *exactly*, so it never parses
a device or applet name out of the string, and a device name containing a dot resolves like
any other. The plugin's applet vocabulary stays the plugin's; core sees a declared name and
a role it does not interpret.

**The delivered secret's key is the requirement, spelled `kind:value`.** A plugin looks its
own material up by the same string it declared, so there is no naming convention between
core and a plugin to drift.

## Two kinds, because a value has two things worth wanting

`pgp` moving a subkey to a card wants **the admin PIN in force**. `yubikey` provisioning
that applet wants **a fresh value from the declared producer**. Both are `pin:` in the naive
spelling, and the difference cannot be inferred from the tree: re-provisioning a drifted
applet mints over a secret that is sitting right there
([ADR-0056](0056-provisioning-is-a-wipe-and-rotation-is-the-only-in-place-operation.md)),
so "resolve from the artifact if one exists, else produce" gets that case backwards. Worse,
rotation — the one in-place operation — needs the old value to authenticate the change and
the new value to change to, simultaneously.

So there are two kinds, `pin` and `new-pin`, and the plugin says which it means:

- `pin: <device secret>.<role>` — the value in force. The artifact's current generation if
  the applet has been provisioned; the declared producer if it has not; a bare prompt if
  cryptid does not provision that applet at all and there is no producer to declare.
- `new-pin: <device secret>.<role>` — a fresh value from the declared producer, refused if
  none is declared.

They occupy distinct keys, so a rotation holds both without a naming trick, and `Budget`
announces both: a producer that prompts is an interaction whichever kind asked for it.

**Considered:** one kind plus a heuristic. Rejected on the two cases above, both of which
are ordinary operations rather than corners. **Considered:** a structured value (`{ pin =
{ device = ...; applet = ...; role = ...; }; }`). Rejected because `Requirement`'s value
is what `describe()` renders into the operator's budget line and what `Budget` dedups on;
a dotted name is legible in both, and the name it spells is one the manifest already has.

## Core satisfies it, so core needs the vault

A device secret is vault-resident, so `pin:` cannot be satisfied with the vault shut. That
is a fact about *core's* way of meeting the requirement, invisible to the plugin declaring
it, so the budget implies `vault-unlocked` from any PIN rather than making every plugin
declare an implementation detail of core's it cannot see.
