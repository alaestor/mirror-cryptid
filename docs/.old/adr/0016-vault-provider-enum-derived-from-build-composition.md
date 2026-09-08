# `vault.provider`'s enum is derived from build-time backend composition, not hardcoded

`vault.provider` selects which backend a given app home directory uses. Its valid values
are not a fixed list core hardcodes forever; they're derived from whichever backend
modules this particular cryptid build was composed with, the same schema-of-schemas
pattern already used for plugins ([ADR-0012](0012-schema-is-a-nix-module-system-with-a-shared-base.md)):
a build wiring in only LUKS has a `vault.provider` enum of exactly `["luks"]`; a build
wiring in both LUKS and the age-tarball backend has `["luks" "age-tarball"]`. Adding a
third backend later means writing a new backend module, not editing a hardcoded enum in
core. This is a closed, build-time-composed set deliberately, not a runtime lookup
against whatever happens to be on `$PATH` — the point is a self-contained ecosystem, not
environment-discovered dependencies.

**Considered:** a fixed string enum (`"luks" | "age-tarball"`) hardcoded in core.
Rejected — every future backend would require editing core's schema definition, which is
exactly the closed-list problem `vault.provider` shares with the plugin system, and
ADR-0012 already rejected that shape for plugins for the same reason.

**Considered:** a freeform string resolved by searching `$PATH` for a matching backend
program at runtime. Rejected — this trades a closed, self-contained build for a
runtime-discovered dependency, which is a materially weaker guarantee about what a given
cryptid build can actually do.
