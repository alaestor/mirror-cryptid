# Device secrets are per-applet artifacts with a derived per-device materialization

[ADR-0019](0019-device-secrets-are-vault-resident-artifacts.md) put a token's PIN, PUK, and
management key inside the artifact model, which settles class, versioning, atomic commit,
and "missing means ask" without inventing anything. It left granularity open, and
[ADR-0054](0054-applet-provisioning-is-declared-by-presence.md) has since made that
question sharp: provisioning is declared per applet, and a secret's *absence* is meaningful.

One artifact per token holding every applet contradicts that. Its contents would silently
vary with which applets are declared, and provisioning OpenPGP alone would rewrite a record
containing PIV's PINs — a write to material cryptid was told not to manage. One artifact per
applet is correct, but loses the thing the legacy `yubicodes.env` was actually good at: the
operator reads *one* file.

Cryptid already has the shape for that. **Each applet's provisioning produces its own
`secret`-class device-secret artifact, and the operator-facing file is a materialization
over them** — the same relationship `recipients.txt` has to the age credentials it merges.
Per-applet generations stay honest; the operator still gets one file.

The materialization is **derived, not declared**. A group declares `members`, `output`, and
`class` because a human chose them; here nothing was chosen. The members are exactly the
applets that device declares under `provision`, the class can only be `secret`, and the
filename follows from the device name, per
[ADR-0023](0023-artifact-paths-are-derived-not-declared.md). Declaring
`provision.openpgp` is what puts OpenPGP's secrets in the file, so the file's contents
cannot disagree with what was provisioned.

Derived is not anonymous. The materialization has a name, a path, and generations, which
makes it a verb target like any other artifact
([ADR-0042](0042-any-declared-artifact-is-a-verb-target.md)) and reachable by a typed edge
like any other reference
([ADR-0040](0040-credential-references-are-typed-edges-a-plugin-declares.md)). A future
export mechanism needs nothing added; what would have broken it is making this a special
file outside the model.

**Considered:** one artifact per token. Rejected on the write-to-unmanaged-material problem
above, which is the same principle
[ADR-0055](0055-cryptid-touches-only-the-applets-it-was-told-to-touch.md) enforces against
resets.
