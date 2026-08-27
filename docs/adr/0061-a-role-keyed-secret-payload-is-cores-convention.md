# A role-keyed secret payload is core's convention, not the minting plugin's

A device secret holds several values at once — OpenPGP's `user` and `admin` PINs, PIV's
`pin`, `puk`, and management key — and the plugin that mints them is usually not the plugin
that needs them. `pgp` moving a subkey onto a card needs an admin PIN `yubikey` wrote and
`pgp` has never heard of.

That leaves exactly three ways to get one role out of one artifact, and two of them are
already ruled out. A consuming plugin reading the minting plugin's files is the cross-plugin
coupling [ADR-0050](0050-no-shared-plugin-library-yet.md) exists to prevent, and it would
make every credential plugin a reader of every device plugin's private format. Core parsing
a format `plugin_yubikey` alone defines puts device vocabulary in core and makes the
plugin's private choice a thing core breaks on.

The third way is the one taken: **a `secret`-class artifact whose payload is a map of role
names to values has a payload shape core defines.** `role=value`, one per line, in a file
core names. Roles stay opaque — `admin` and `management-key` mean nothing here, and which
roles an applet has, what shape each must take, and what any of them is for remain the
device plugin's, since judgment follows scope
([ADR-0038](0038-judgment-follows-scope.md)). Core's entire interest is pulling one
named value out and handing it to whoever declared `pin:` for it
([ADR-0060](0060-a-pin-requirement-names-a-device-secret-and-a-role.md)).

This is a narrow convention, not a general artifact format. Nothing else in the tree gains a
required shape: a `pgp` generation stays whatever `pgp` writes. It applies to the artifacts
core itself has to read *into*, which today is device secrets and may never be anything
else.

`role=value` rather than JSON for the reason
[ADR-0026](0026-a-generation-is-a-directory-named-timestamp-then-number.md) gives about
generations: a payload built by hand with a text editor during a recovery reads back the
way its author expects, and blank lines and `#` comments are tolerated for the same
reason. It is the same shape as ADR-0058's operator-facing file without being that file —
that one is rendered *from* these by the plugin that owns them, has a header, merges every
applet on a token, and is never read back.
