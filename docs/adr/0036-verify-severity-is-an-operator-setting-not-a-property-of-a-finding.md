---
status: amended by ADR-0073 (per-diagnostic naming and levels)
---

# `verify` severity is an operator setting, and governs cryptid's own findings only

A `verify` warning with no teeth is easy to ignore indefinitely, but making any individual
check enforceable would push cryptid toward acting on its own judgement, which
[principles.md](../principles.md)'s "rules may resolve, not decide" forbids. Severity is
therefore a separate, orthogonal knob rather than a property any check carries:
`settings.warnings-as-errors` in the schema promotes every `verify` warning to a failure
that blocks the way a `PROBLEM` finding already does, and `--werror` / `--no-werror`
override that setting for a single invocation in either direction. An operator can force
strictness once to confirm they have cleared everything, or silence it once without editing
the schema, and neither becomes the persistent state. Nothing is ever silently strict, and
the override is always visible on the command line that used it rather than buried in a
flag file. This introduces the `settings` block, which the schema does not have today.

The setting governs **cryptid's own findings only** — the `Level` vocabulary `verify.py`
produces — and never whatever a wrapped tool writes to its own stderr. `sq`, `gpg`,
`cryptsetup`, or any plugin's implementation emitting a warning to its own output is a
logging concern belonging to that tool, not a `Finding` cryptid made, and it is not
promoted, suppressed, or otherwise governed here. A plugin that wants an
implementation-detail warning to become a cryptid-level finding must say so explicitly, by
returning it as a `Finding` from its own `probe` support the way `expiry_is_not_imminent`
does. Conflating "a tool printed something" with "the `verify` model has an opinion" would
smuggle tool-specific prose into core's output, which
[ADR-0031](0031-printed-commands-come-from-the-plugin-not-from-core.md) already draws a
line against on a different surface.

Promotion changes an exit status and nothing else. A promoted finding never becomes an
interactive prompt, never opens a workflow, and never causes cryptid to mutate anything:
`verify` remains a diagnostic that produces a report, and every mutating operation stays
operator-invoked `apply`. **Considered:** making individual checks declare their own
severity, which was rejected because it distributes a policy decision across every plugin
that implements a check and leaves the operator no single place to state how strict this
deployment is. **Considered:** leaving warnings advisory with no escalation path at all,
rejected for the reason at the top — an advisory nobody can convert into a gate is one
nobody acts on.
