# Presence is a targetless device verb answering a tri-state

[ADR-0068](0068-card-present-is-a-serial-assertion-and-core-orders-by-applet.md) settled
what `card-present: <device>` *means* -- the token in the reader reports the serial that
device record holds -- and left the mechanism open. Core asks a device plugin through a
verb that takes **no target**, the way `describe` does, and the plugin answers a
**tri-state** for the serial it was handed: `present`, `absent`, or `unable-to-look`.

A target kind was the obvious alternative and is the wrong tool. Every kind in
`manifest.KINDS` names an artifact with a path, a confidentiality class, a generation, and
a place in `verify`, `endangered`, and garbage collection. Presence is none of those: it is
a transient observation with no value to hold, no file to derive a path for, and nothing to
version. Giving it a kind would mean teaching path derivation about an entity that never
produces a file, in order to model a question whose answer is stale the moment it is given.

The tri-state is the same distinction ADR-0068 already insists on for `probe`'s
`exists: null`: "unable to look" and "not there" are different facts. A bare list of
visible serials collapses them, and does so in exactly the case that matters --

```
$ ykman list --serials    # against the hardware double, inside the isolation namespace
                          # (no output, exit 0)
```

-- where an empty list is indistinguishable from an absent token. The double is recognised
as a *reader* (`ykman list --readers` reports both vpcd slots) but not as a YubiKey, because
it does not reproduce Yubico's PID/ATR allowlisting. A device-enumeration answer is also the
wrong shape on real hardware: every other hardware call this project makes is reader-scoped
(`oct --card <ident>`, `ykman -r <reader>`), so enumeration answers "some token with this
serial is attached", not "the token in the reader I am about to write to". Handing the
plugin the serial and taking back a tri-state lets each applet family choose its own
reader-scoped primitive -- `oct info` for OpenPGP, which `resolve_identifier` already does
as a side effect -- instead of core assuming an enumeration call exists.

The check resolves **in the interaction budget**, beside `pin:`, and refuses the invocation
before anything moves. That is the whole point: a wrong token in a five-target invocation
should cost the operator nothing, not four successful writes and a surprise. `session.py`
already unions requirements across the resolved target list and refuses from `plan`, the
verb that cannot mutate, and `ordering.key` already knows every target's `(device, applet)`
pair -- so the union is one question per distinct device, not one per target.

Read-only verbs carve out. Refusing a `probe` outright would contradict ADR-0068's own rule
that a read-only verb answers rather than fails, so for `probe` and `verify` a wrong or
unreadable token makes the answer `exists: null` with a finding attached, never an error.

**Considered:** a `devices` target kind with its own `probe`, rejected above.
**Considered:** overloading the derived per-device `materialization` target's `probe`,
rejected because it conflates the materialized file on disk with the token in the reader,
which are the two facts ADR-0068 most wants distinguishable. **Considered:** core running
`ykman list --serials` itself, rejected because core does not run device tools -- that is
the device plugin's entire reason to exist.
