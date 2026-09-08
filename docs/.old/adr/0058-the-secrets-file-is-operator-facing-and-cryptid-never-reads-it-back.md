# The secrets file is operator-facing, and cryptid never reads it back

The legacy `yubicodes.env` worked: `yubi-reset` appended `KEY=value` lines to a timestamped
file and `load-secrets` `source`d the most recent one, so every later operation found the
PINs already in its environment. The format is worth keeping and the mechanism is not, and
the two have to be separated deliberately or the second gets inherited with the first.

**The format is `KEY=value`, and it is chosen for the recovery invariant.** An operator
working a token without cryptid — the case
[ADR-0017](0017-recovery-invariant-binds-instructions-not-toolchain-availability.md) binds
that invariant to — can read an env file by eye and `source` it with nothing installed. No
other format is simultaneously that legible by hand and that usable by a script.

**The mechanism is not sourcing, and cryptid is not a reader.** Cryptid resolves a device
secret from the *artifact*, delivered by descriptor exactly as every other secret is
([plugins.md](../plugins.md)); it never parses the materialized file. The file therefore has
exactly one consumer and that consumer is a human. Sourcing it is a supported convenience
with its cost stated in the file's own header: it puts every PIN into a process
environment, readable through `/proc/<pid>/environ`, inherited by every child, one `set -x`
or crash dump from a log. In an airgapped ephemeral session that is a trade the operator is
entitled to make. It is not the trade every operator is making, and defaults are what get
inherited by people nobody asked.

Only the current generation is materialized, so the file an operator reads never holds a
superseded PIN.

`recover` renders from the same artifacts rather than pointing at this file. ADR-0032 makes
`recover` mandatory and for a token its answer is "here is the PIN and here is the command"
— prose with commands, generated from the rule definitions like `RECOVERY.md` is. It may
document that the materialized file exists and demonstrate `cat`ing or sourcing it as a
convenience, and that is the extent of the relationship. Merging the two would make one file
serve two audiences and drift for both.

One legacy detail deliberately not inherited: `yubi-reset` gives the OpenPGP user PIN and
the FIDO PIN the same value. They are independent secrets on independent applets and are
minted independently here; an operator who wants them equal can say so.

**Considered:** having cryptid read the materialized file as its source of PINs, which is
what the legacy scripts effectively did. Rejected — it would make the file load-bearing,
and a load-bearing file is one that cannot carry a warning about its own exposure.
