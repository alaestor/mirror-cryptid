# Rotation cadence is a flat cryptid-scope field, and `meta` is expository only

`rotationCadence` took values like `extend/13mo`, where the prefix named the operation to
perform when the cadence came due. That prefix was the defect. `extend` is a PGP-native
operation on a PGP-native field — it extends a certificate's `expiry` — and putting it in a
type-agnostic core field made cadence read as an expiry concern, which invited the further
mistake of demoting the whole field to metadata on the grounds that cryptid does not enforce
it. The value is therefore a bare duration string, `"13mo"`, and nothing else. `"never"` is
a legitimate value and means something the absence of the field does not: a decision was
made not to rotate this, which reads differently at 3am from silence. The name
`rotationCadence` stays; only the value shape was ever wrong.

The field stays **flat**, in the shared credential base, because it is cryptid's own
vocabulary applied to every credential regardless of type — the exact predicate
[ADR-0037](0037-plugin-options-nest-under-config.md) uses to decide the bucket. It remains
mandatory with no default per
[ADR-0005](0005-no-protocol-level-defaults.md): every credential has a rotation policy even
when it has no native cryptographic expiry. And it is purely diagnostic. Cadence never
prompts, never opens a workflow, and never mutates anything; `verify` reports on it and
stops there. An operator who wants a cadence to bite can express that themselves, by setting
the plugin's own `expiry` to match and turning on `warnings-as-errors` — which is
[ADR-0038](0038-judgment-follows-scope.md)'s division exactly, with cryptid supplying the
ways to express a policy and never the judgement behind one.

That leaves `meta` with one job, and this decision narrows it to that: **exposition**. It
carries free text in place of the comments a manifest would throw away, and nothing reads it
to decide anything. **Considered:** defining `meta` as the home for whatever cryptid reads
but never acts upon, which would have pulled `rotationCadence` into it. Rejected because the
predicate is unstable — every field is read by something, and "acts upon" invites an
argument about whether printing a warning counts — and because it would have put a mandatory
field inside a block whose entire remaining content is optional prose. The bucket a field
belongs to is decided by who consumes it, and cadence's consumer is core.
