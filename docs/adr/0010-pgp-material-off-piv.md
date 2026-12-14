---
status: accepted
---

# PGP material does not land on the PIV applet

A `pgp` credential lands on the OpenPGP applet or stays in the vault, and PIV is not a placement option for it. Only GnuPG's `scdaemon` can make an OpenPGP signature with a PIV-resident key, and it reaches PIV only when a host-wide `scdaemon.conf` sets `application-priority piv`. Rehearsal on the hardware double showed that setting is exclusive rather than an ordering, because `scdaemon` then selects PIV and never offers the OpenPGP applet, so giving a delegate certifier a PIV home would cost the operator `gpg` access to the applet their primary identity already occupies. The constraint binds PGP material alone, leaving non-PGP landings on PIV and the applet's own provisioning untouched, and a tool that certifies from a PIV-resident key without `scdaemon` would reopen the question.
