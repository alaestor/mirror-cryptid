# Cryptid touches only the applets it was told to touch

Once provisioning is declared per applet
([ADR-0054](0054-applet-provisioning-is-declared-by-presence.md)), a token may carry
credentials cryptid must not disturb, on the same physical device it is otherwise asked to
converge. The legacy `yubi-reset` is the specimen of getting this wrong: it opens with
`ykman fido reset`, `ykman piv reset`, `ykman openpgp reset`, and follows with
`ykman config nfc --disable-all` and a sweep of `usb --disable`. On a token whose PIV is
somebody else's, converging OpenPGP that way destroys their credentials, silently, once.

Three rules, one principle.

**Convergence is applet-scoped.** Provisioning an applet uses an applet-scoped reset —
`oct system factory-reset`, `ykman piv reset` — never a device-wide one. A device-wide
destructive operation is refused on any token that has an applet cryptid was not told to
provision. It becomes available only when every applet on the token is declared, and even
then it is not the default route.

**Transports are disabled by explicit enumeration.** `ykman config usb/nfc` is the one
proprietary operation that crosses the applet boundary, and `--disable-all` is a sweep
whose blast radius is defined by what happens to be on the token. The schema names the
transports to disable and cryptid disables exactly those. Evaluation refuses a disable that
would strand a declared applet. This is more typing than the legacy sweep and it is the
right kind of more typing.

**`plan` names what each step destroys, per applet.** Some settings are freely changeable
and some require a reset that destroys every key in the applet. A declarative model whose
only convergence path for a drifted field is "wipe it" has to say so out loud, before the
operator agrees to anything — otherwise `plan`'s contract of no surprises holds only for
the reversible half of the work.

Together these make the schema's silence protective rather than ambiguous: an applet
cryptid was not told about is one it cannot reach, and that property is enforced at
evaluation time where possible and at the point of use otherwise.

**Considered:** reset the device and restore what was there. Rejected — cryptid cannot
restore what it does not hold, which for an unprovisioned applet is everything, and a
resident key is non-exportable by construction. The operation is not recoverable, so it
must not be reachable.
