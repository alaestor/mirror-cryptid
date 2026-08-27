# A double is substituted outside cryptid's code

A test double for hardware has to be selected somehow, and the obvious spellings are an
environment variable, a schema field, or a flag. Each of them is a switch that ships in the
built artifact, and the thing on the other side of that switch is "cryptid believes a token
was provisioned when it was not" — followed by a generation record that looks exactly like
a real one. That is not a testing convenience with a small blast radius; it is a way to
forge the state cryptid exists to be trusted about.

There is no need for one. Cryptid's code already performs ordinary `$PATH` lookups by
name, because the Nix build wraps `$PATH` with the exact store paths it pinned
([tooling.md](../tooling.md)). Substitution therefore belongs entirely to whoever composes
that `$PATH`, which in a test is the harness and in production is the build.

**No shipped branch may take a double.** Substitution happens at `$PATH` for the recording
stand-ins and beneath the real binaries at the PC/SC layer for the applet rig. Cryptid
contains no environment variable, schema field, or flag that names, detects, or
accommodates a double, and it contains no code that behaves differently when one is
present — because it cannot tell.

One corollary, which is the same principle pointed at the other risk. `selftest` reports
pass, fail, or unreachable, and a check needing a token reports `unreachable` when none is
attached ([ADR-0018](0018-selftest-gates-generative-apply-and-is-a-flake-check.md)). Under
a double those checks could go green, turning an honest "not covered here" into a false
"covered" — precisely the overstated fidelity
[ADR-0052](0052-simulated-hardware-is-layered-at-the-applet-boundary.md) is written against,
and worse for being invisible. **A hardware `selftest` check under simulation stays
`unreachable`.** `selftest` keeps meaning "are the pinned binaries and real hardware
behaving"; assertions against doubles live in the test suite, where a fixture belongs.

This costs nothing and removes a whole class of "we thought that was covered."

**Considered:** an environment variable gated to non-release builds. Rejected — the gate is
another thing that can be wrong, and the failure it guards against is silent forgery of
provisioning state. A mechanism cryptid cannot express at all is stronger than one it
promises not to use.
