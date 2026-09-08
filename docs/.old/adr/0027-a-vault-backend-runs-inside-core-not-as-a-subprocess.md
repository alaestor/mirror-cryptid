# A vault backend runs inside core, where a plugin runs as a subprocess

[plugins.md](../plugins.md#two-categories-plugin-and-backend) already separates the two:
a plugin is an extension that adds a credential mechanism, and a backend is an
infrastructural dependency core relies on. The interface styles follow that split.
A plugin is a subprocess speaking JSON on stdio
([ADR-0021](0021-plugin-wire-format-is-json-on-stdio.md)), deliberately
language-agnostic so the legacy shell scripts can become plugins nearly unchanged. A
backend is a Python module inside core, selected by name.

The deciding argument is the unlock passphrase. A subprocess boundary means handing it
across one — argv is world-readable, an environment variable leaks to children, and a pipe
means designing a passphrase-passing protocol whose only purpose is to cross a boundary
nothing asked for. Keeping the backend in-process means the passphrase goes from the
prompt to `cryptsetup`'s stdin and touches nothing else on the way.

Three smaller things point the same direction. `close` has to be reliable, and a backend
that can die between "unmounted" and "detached" leaves plaintext attached with nobody
left to notice. The set of backends is closed at build time anyway
([ADR-0016](0016-vault-provider-enum-derived-from-build-composition.md)), so the runtime
discovery a subprocess interface buys has nothing to discover. And both shipped backends
are first-party, which means Python, standard library only
([ADR-0020](0020-core-and-first-party-plugins-are-python.md)).

The cost is real and worth naming: a third-party vault backend is not possible without
patching core. That is the same statement plugins.md already makes by calling a backend an
infrastructural dependency rather than an extension, but it is sharper here, and it is the
decision to revisit if someone wants a backend cryptid does not ship. The five verbs are
the seam that keeps that revisit cheap: `init`, `open`, `close`, `status`, `rekey` is the
whole contract, and it says nothing about being called in-process.

`vault.provider` still gates which backend a schema may name, and it still comes from the
composed backend set in Nix. Core's job at runtime is only to map a name that already
survived that enum onto an implementation, so an unknown one means a build shipped a
backend module with no implementation behind it — a build error wearing a runtime error's
clothes, and worth a message that says so.

**Considered:** backends as subprocesses, for symmetry with plugins. Rejected — symmetry
is not a reason, and it would buy an ABI whose only consumers are two modules in this
repo, at the cost of the passphrase-handling story above.
