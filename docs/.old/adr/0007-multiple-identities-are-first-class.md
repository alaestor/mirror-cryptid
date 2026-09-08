# Multiple PGP identities are first-class, not a special case

The schema supports more than one PGP identity (e.g. personal and work) as a natural
consequence of the multiplicity every other credential type already has — nothing about
the architecture assumes exactly one. We considered deferring this as YAGNI, since the
current deployment has a single identity, but rejected that: supporting N identities isn't
extra machinery bolted on for a hypothetical case, it's declining to special-case "the one
identity" when every other credential type is already expressed as a list.
