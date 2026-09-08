# The plugin wire format is JSON on standard I/O

[plugins.md](../plugins.md)'s YAGNI warning left the serialization between core and a
plugin process deliberately undecided, to be discovered during the PGP-first
implementation pass. That deferral is now resolved in favour of JSON on stdin/stdout.

The warning was right about the *shape* of the messages — what `plan` returns, how a
`requires:` manifest is encoded, what `probe` reports as observed reality. Those are
genuinely better discovered against three real plugins than designed for zero. It was
over-cautious about the *encoding*, which is a separate question with one obvious answer.
Since [ADR-0020](../.old/adr/0020-core-and-first-party-plugins-are-python.md) makes plugin language a
free choice, the encoding has to be the boring universal one or that freedom is a fiction:
JSON is a one-liner from shell (`jq`), Python (standard library), C++ (any of a dozen
headers), and Nix (`fromJSON`/`toJSON`) simultaneously. `oct` already offers JSON output,
so the PGP plugin is parsing it regardless.

Leaving the encoding open costs every plugin author a decision and buys nothing, because
no plugin can be written without picking one anyway.

**Considered:** continuing to defer, per the original YAGNI warning. Rejected — the
warning's own logic doesn't apply here. Deferring is right when the second and third
concrete case will teach you something; three plugins will teach us the message shapes and
nothing whatsoever about whether JSON is the right encoding, because that answer is fixed
by the language-agnosticism constraint before any plugin exists.

**Considered:** a line-oriented or key-value format, on the grounds that it is easier to
read in a terminal and easier to emit from shell. Rejected — `requires:` manifests and
`probe` output are nested, and flattening them into a line protocol reinvents a worse JSON.
Readability at the terminal is a `jq` invocation away.
