# Sealing a vault needs the passphrase that opened it, so age-tarball closes in-process

`close` takes no passphrase, and for LUKS it needs none: `luksClose` detaches a device the
kernel already holds the key for, so any process with root can close a vault any other
process opened. The age-tarball backend cannot borrow that. Closing it means re-encrypting
`private/` back into `vault.age`, and encryption needs the key. Passphrase-only
([ADR-0014](0014-vault-backend-is-a-pluggable-interface.md)) means there is no second
recipient to seal against, which is the invariant working as intended rather than a gap.

So the backend remembers the passphrase from its own `open` and uses it in `close`, and a
process that did not open the vault refuses to close it, in those words. The material is
not lost when that happens — it is sitting in `private/` in the clear, which the refusal
says — but returning it to a container is an operator's move, not a verb cryptid can
perform on its own.

The alternative is widening `close` to accept a passphrase. That is rejected because it
pushes a backend's internals into every caller: core would have to prompt for a passphrase
on close *in case* the backend is age-tarball, and the five verbs stop being a contract
that says nothing about what is underneath them. A backend paying a cost the interface
does not know about is the correct place for the cost to land.

This is a real difference in operational behavior between two shipped backends, and it is
named here rather than smoothed over. It bounds nothing else: cryptid's own invocations
open and close within one process, so the divergence is visible only to an operator who
leaves a vault open across invocations, and for that operator age-tarball is the weaker
choice. `status` is unaffected — it reads `private/` either way, and answers by observation
rather than by memory.

**Considered:** persisting the passphrase somewhere the next process could find it.
Rejected outright — that is a keyfile with extra steps, and it would defeat the recovery
invariant it is trying to work around.
