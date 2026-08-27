# Sealing a vault needs the passphrase that opened it, so age-tarball closes in-process

`close` takes no passphrase, and for LUKS it needs none: `luksClose` detaches a device the
kernel already holds the key for, so any process with root can close a vault any other
process opened. The age-tarball backend cannot borrow that. Closing it means re-encrypting
`private/` back into `vault.age`, and encryption needs the key. Passphrase-only
([ADR-0014](0014-vault-backend-is-a-pluggable-interface.md)) means there is no second
recipient to seal against, which is the invariant working as intended rather than a gap.

So the backend remembers the passphrase from its own `open` and uses it in `close`. A
process that did not open the vault has nothing remembered, and **asks for the passphrase
itself** rather than refusing: opening a vault manually and closing it manually are
symmetric operator moves, and a `close` that only works inside the process that opened it
makes the vault unclosable for exactly the operator who wanted to inspect `private/`
between invocations. The prompt lives inside the age-tarball backend, which already owns a
pty prompt path for `age`; nothing above the backend learns that this backend prompts.

The alternative is widening `close` to accept a passphrase. That is rejected because it
pushes a backend's internals into every caller: core would have to prompt for a passphrase
on close *in case* the backend is age-tarball, and the five verbs stop being a contract
that says nothing about what is underneath them. A backend paying a cost the interface
does not know about is the correct place for the cost to land — which is the same reasoning
that puts the prompt inside the backend rather than in `Vault.close`'s signature.

This is a real difference in operational behavior between two shipped backends, and it is
named here rather than smoothed over. It bounds nothing else: cryptid's own invocations
open and close within one process, so the divergence is visible only to an operator who
leaves a vault open across invocations, and for that operator age-tarball is the weaker
choice. `status` is unaffected — it reads `private/` either way, and answers by observation
rather than by memory.

**Considered:** *cryptid* persisting the passphrase somewhere the next process could find
it. Rejected outright — that is a keyfile with extra steps, and it would defeat the recovery
invariant it is trying to work around.

That rejection is about cryptid writing a secret down, and it has been read more broadly
than it means. An operator exporting `CRYPTID_VAULT_PASSPHRASE` in their own shell, or
wrapping cryptid in a script that does, is **not** what is rejected here: the secret is
theirs, it is already in their session, and cryptid reading an environment variable creates
no artifact that outlives it. So cryptid consults that variable wherever it would otherwise
prompt for the vault's passphrase, and prompts when it is unset. Set-but-wrong and
set-but-empty are refused, naming the variable, rather than falling back to a prompt — a
fallback would make a broken wrapper indistinguishable from an unset one, and the operator
would "fix" it by typing the passphrase and never learn. The exposure this buys the
operator — `/proc/<pid>/environ`, inheritance by every child cryptid spawns, shell history
if exported inline — is recorded in [threat-model.md](../threat-model.md).
