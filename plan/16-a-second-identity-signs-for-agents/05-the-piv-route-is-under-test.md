---
tags:
  - type/plan/task
  - scope/plugin/pgp
status: done
blocked-by: []
---

[[03-the-piv-certifier-is-not-built]] dropped the PIV route on three objections. Two of
them were wrong as written, so the conclusion was re-tested rather than inherited. This
note records what the experiment found.

**The route works mechanically, and the objection that survives is the one that kills it.**
The conclusion is recorded as ADR-0010; this note is the evidence behind it.

## What was run

`gpg --card-status` and `gpg-card list` against the hardware double, inside its isolation
namespace and its own `pcscd`, with a throwaway `GNUPGHOME` carrying `disable-ccid`,
`pcsc-shared`, and `debug-level guru`. Nothing touched the operator's real token or live
agent. Two configurations: scdaemon's default application priority, and
`application-priority piv`.

## The double was not faithful enough to answer the question

Two gaps had to be closed first, both fixed in `fix(yubikey): make the double recognisable
as a PIV card`. Neither was the Discovery/CHUID gap this note predicted, though that one
was real too and is included.

- **PIV SELECT answered with an empty body.** `scdaemon` parses the Application Property
  Template (`61`) from SELECT's reply to decide the applet is PIV. Without it, it selected
  the applet, concluded nothing was there, and fell through to OpenPGP -- reporting
  `APPTYPE openpgp` and never issuing a single PIV `GET DATA`. The reply now carries the
  template, as OTP's and CTAP's already did.
- **A fresh applet served no objects at all.** `objects` started empty, so CHUID
  (`5FC102`) and Discovery (`5FC107`) both answered `6A82`, as predicted. Both are now
  populated at reset.

The OpenPGP applet had the mirror-image gap: Cardholder Name (`5B`), Language Preference
(`5F2D`) and Sex (`5F35`) are read individually, not only through the `65` template, and
each refusal was fatal in turn. All three now answer.

## Answers

**1. Does `scdaemon` recognise the double as PIV?** Yes, with
`application-priority piv`. Both commands exit 0 and report `Application type .: PIV`,
with the serial taken from the CHUID GUID. It then walks the full object catalogue --
every certificate slot, standard and retired.

**2. Can `gpg` build an OpenPGP primary from a PIV-resident key?** Not established. The
applet is recognised and enumerable, but the double implements ECCP256 only, while the
route needs a key the OpenPGP side will accept. Answering this properly needs either
ed25519 in the double's PIV applet or the real token.

**3. What does `--pcsc-shared` cost, and what does switching applets cost?** Overtaken by
the result below, which removes the reason to measure it.

## Why the route is still rejected, now on evidence

`application-priority piv` is not a preference among applets that `scdaemon` will fall back
from. With it set, scdaemon selects PIV and stops there -- the OpenPGP applet is never
offered, and `APPTYPE openpgp` never appears. Without it, PIV is never reached.

That is a single host-wide setting, in a file shared by every GnuPG consumer on the
machine, which selects *exactly one* of the operator's two applets. Setting it to suit
cryptid would take the operator's own OpenPGP applet -- the one their git signing uses --
out of reach of `gpg`. [[03-the-piv-certifier-is-not-built]]'s second objection was the
right one, and it is stronger than it was written: the cost is not that cryptid changes
host GnuPG behaviour, it is that the two applets are mutually exclusive under it.

The first objection (a daemon in the critical path) stands as an architecture concern. The
third (PC/SC isolation) was wrong: `--pcsc-shared` exists and is hidden from both `--help`
and `gpgconf --list-options scdaemon`, discoverable only via `man scdaemon`.

## What this leaves

The vault-resident delegate, as [[03-the-piv-certifier-is-not-built]] already concluded.
The schema question the route would have forced -- `applet` per-recipe rather than
per-type, in `describe` and so in `ordering.by_applet` and `endangered.py` -- does not
arise, and is not worth doing speculatively.

# Tasks
- [x] Drive `gpg-card`/`gpg --card-status` at the double inside the harness and record how
      far scdaemon gets
- [x] Fix the double's fidelity gaps first, so a negative result would have meant something
- [x] Establish whether an OpenPGP primary can be built on a PIV-resident key --
      *unresolved, and now moot*
- [x] Measure what switching applets costs -- *moot: the setting that reaches PIV forecloses
      OpenPGP entirely*
- [x] Decide `applet`-per-recipe vs per-type -- *not needed; the route is rejected*
- [x] Revise [[03-the-piv-certifier-is-not-built]] to match
