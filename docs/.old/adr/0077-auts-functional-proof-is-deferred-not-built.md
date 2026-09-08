# AUT's functional proof is deferred, not built

[ADR-0030](0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md) defines
`proof` for a landed PGP subkey as two checks: the certification binds to its declared
`certifiedBy` primary, and the subkey "does the thing its purpose says (sign and verify,
encrypt and decrypt, authenticate)". The first two are unambiguous and buildable once a
subkey is landed: `oct sign detached` and `oct decrypt` are real pinned-tool commands that
either succeed against real material or don't. Authenticate has no equivalent. A real
OpenPGP applet answers AUT with `INTERNAL AUTHENTICATE` (`INS 88`), a different command
from PSO:COMPUTE DIGITAL SIGNATURE even though the operation is the same shape underneath
— and neither `oct` nor `sq` sends it. `oct`'s whole surface is `status`/`admin`/`pin`/
`system`; there is no `oct auth`. This was surveyed and left open across two prior
sessions (see `plan/09-hardware-credentials/03-pgp-on-the-openpgp-applet.md`'s own
history) without a decision, which is the thing this ADR closes.

**AUT gets no functional proof for now.** A landing's `proof` checks certification binding
for every purpose, including AUT, but skips the functional half for AUT specifically and
says so plainly rather than silently reporting success or crashing —
`constants.AUT_PROOF_UNSUPPORTED` is the message future `proof` code must surface, and
exists now as a named stub even though `proof` itself is not yet wired for landings at all.
This is deferred, not solved: AUT's real-world use is SSH client authentication through
`gpg-agent --enable-ssh-support`, or occasionally TLS/SASL client-cert auth, and closing
this properly means driving one of those for real, not merely finding a lower-level card
command.

**Considered, in order of how much each costs against what it actually proves:**

- **Drive `gpg-agent`'s ssh-agent path for real** — a genuine SSH handshake
  (`ssh-keygen -Y sign`, or a loopback `sshd`/`ssh` pair) against the card, through
  `gpg-agent --enable-ssh-support`. This is the sharpest possible proof, because it is the
  actual operation AUT exists for, not a synthetic card command. Rejected for now, not
  permanently: it is a much heavier dependency for one `proof` check (a real SSH client
  and server, agent socket plumbing, `gpg-agent` configuration), and this plugin has never
  reached outside `oct`/`sq` into GnuPG's own agent stack before. Worth revisiting first
  if real demand for AUT-purpose landings materializes, since it is the option that
  actually proves the claim ADR-0030 makes.
- **Send `INTERNAL AUTHENTICATE` directly**, bypassing `oct`/`sq` with a raw APDU (or
  through `gpg-connect-agent`'s `scd` interface, if that turns out to expose an
  equivalent command — not checked empirically). Rejected as a raw APDU: it breaks this
  project's own standing convention of driving real pinned tools rather than hand-rolling
  card protocol inside a security-sensitive plugin (the same reasoning
  [ADR-0072](0072-the-double-implements-p-256-and-never-handles-real-material.md)'s
  guardrails protect against, applied to a real card instead of the double). Whether
  `gpg-connect-agent scd` has a pinned-tool-shaped path to the same command is worth
  checking before ruling this out entirely, but that check has not been done.
- **Binding-only, silently**, treating AUT the same as SIG/DEC in `proof`'s reported
  shape. Rejected — it would make `proof` claim a check it never performed, which is
  exactly the silent-failure mode ADR-0030 exists to close. If AUT's functional check is
  skipped, `proof`'s own answer has to say so.

**What's chosen**: binding-only, said explicitly. When `proof` is eventually built for PGP
landings, an AUT-purpose target's answer reports the binding check's result and separately
states that its functional check did not run, via `AUT_PROOF_UNSUPPORTED`'s message —
never a silent pass and never a crash. This is not a permanent design; it is a scoped
deferral, closed here so the next `proof` implementation session has a decision to build
against instead of a third open survey.
