# Runbooks and command references are generated from rule definitions, never hand-authored prose

`cryptid explain` and the on-disk `RECOVERY.md` both print the literal manual
procedure — including real commands, paths, and fingerprints — for any declared
operation, derived directly from the rule definitions rather than written and
maintained separately. We chose generation over hand-maintained prose because
that's precisely how the legacy protocol document and the legacy scripts drifted
apart: prose written once and never revisited stops matching the implementation,
silently. `RECOVERY.md` regenerates on every state-mutating cryptid invocation,
not on a schema-change check, since detecting "did the schema change" is itself
a source of staleness bugs and cryptid already has no other state to consult.
Hand edits made to the app home directory outside of cryptid (which no-lock-in
requires to keep working) can still leave `RECOVERY.md` stale between cryptid
runs; that gap is accepted as a RISK rather than solved, since solving it would
require cryptid to detect drift it's supposed to tolerate.
