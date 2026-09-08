# Diagnostics are named, and levelled individually by the operator

[ADR-0036](0036-verify-severity-is-an-operator-setting-not-a-property-of-a-finding.md) put
severity in the operator's hands with a single global knob, `settings.warnings-as-errors`,
and considered and rejected per-check severity. Its reason was that per-check severity
"distributes a policy decision across every plugin that implements a check and leaves the
operator no single place to state how strict this deployment is". That objection is about
*checks declaring their own worth*, and it still stands. It does not reach the shape adopted
here, which keeps the decision in one operator-owned place and merely makes it finer:

```nix
settings.diagnostics.<name> = "off" | "debug" | "info" | "warn" | "error";
settings.warnings-as-errors = true;   # unchanged, from ADR-0036
```

Each finding core emits carries a **name**; the operator says what that name is worth.
`warnings-as-errors` and `--werror` / `--no-werror` survive intact and are not made
redundant by it: a per-name level says what a finding is *worth*, while `--werror` says how
strict *this run* is. Retiring the override would mean the only way to do a strict
pre-release pass is to edit the schema and remember to edit it back, which is the persistent
-state trap ADR-0036 was avoiding.

**An unknown name is refused at evaluation.** `settings.diagnostics.sole-certifer` is a
policy the operator believes they set and did not -- silence in exactly the place a
misconfiguration is least visible, which is the failure class
[ADR-0069](0069-presence-is-a-targetless-device-verb-answering-a-tri-state.md) refuses
elsewhere in the same breath. The set of names is core's own and finite: ADR-0036 scopes
this knob to "cryptid's own findings only", so names are not derived from the composed
plugin set the way the `type` enum is, and a plugin's finding is not governed here. The
friction this adds when a name goes away is friction the schema already has -- removing a
plugin already fails evaluation for anything that named it.

**Considered:** free-form names with unknown ones ignored, rejected above. **Considered:**
per-name levels replacing `warnings-as-errors` entirely, since `off` and `error` subsume
suppression and promotion. Rejected -- they look redundant and answer different questions,
per the second paragraph.
