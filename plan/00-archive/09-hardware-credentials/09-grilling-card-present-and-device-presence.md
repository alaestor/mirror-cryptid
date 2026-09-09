---
tags:
  - type/plan/task
  - scope/core
  - scope/yubikey
status: done
---

Settle how core asks "is *that* physical token in the reader" before it is willing to run
`card-present: <device>` against anything. [ADR-0068](../../docs/adr/0068-card-present-is-a-serial-assertion-and-core-orders-by-applet.md)
already settled the *rule* -- a serial assertion, checked once, cheap and touchless -- but
not the *mechanism*, and `02`'s own checklist says so plainly: "no requirement kind or
serial-enumeration call exists yet; genuinely new plugin-facing surface, not attempted this
pass." [[plan/00-archive/09-hardware-credentials/02-landings-in-schema-and-core]]'s `card-present`
item is blocked behind this grilling rather than being implemented ahead of it.

## Why this needs grilling rather than direct implementation

Investigated while attempting the item directly: there is no `devices`-kind target today,
anywhere -- only `devices.<name>` schema records (name, serial, `meta`) and
`<device>.<applet>` device-secret artifacts, which is a different entity keyed by applet, not
by device. `card-present:` per ADR-0068 is device-scoped and applet-agnostic on purpose --
the assertion is "this serial is in the reader," true or false independent of which applet a
verb is about to touch. Answering that generically means core calling into a device plugin
for a serial listing, and no plugin publishes a verb that does that yet:

- `plugin_yubikey/provision.py`'s `resolve_identifier` confirms presence *as a side effect*
  for the OpenPGP path only (`oct list` / `oct info`, because `oct` names cards by an
  `ident` string core has to resolve to a serial anyway). The PIV path returns the declared
  serial unchecked -- `ykman`'s own presence check, if any, happens later, inside whatever
  command core goes on to run.
- There is no `ykman list`-equivalent call anywhere in the codebase serving this purpose.

Wrong-token operations are exactly the quiet failure ADR-0068 exists to catch (a wrong-token
`apply` lands a credential nowhere the operator will look; a wrong-token `probe` reports a
healthy credential as missing) -- inventing the shape of this check unsupervised risks
getting a security-relevant precheck wrong, the same reason `copy-to-card`'s subkey shape and
the PIV responder's ECDSA gap are parked on user input rather than built solo.

## Questions to settle

- **Is this a new target kind (`devices`), a new verb, or an extension of an existing one?**
  A `devices`-kind target with its own `probe` (mirroring how `landings` and
  `materializations` are already distinct kinds dispatched through the same plugin
  executable) is the shape that fits the existing dispatch pattern most closely -- is that
  right, or does `card-present` want something narrower?
- **Which tool call actually answers it, per applet family?** `oct`'s answer already exists
  (`resolve_identifier`'s OpenPGP path); PIV's does not -- `ykman list --serials` (or
  equivalent) needs the same verification against the pinned `ykman` this project already
  gives every other tool call, not just `--help`.
- **Where does core cache the answer for one invocation?** `session.py`'s `Budget`/`Session`
  already dedupes a repeated requirement (two targets needing the same card is one card, not
  two) -- does `card-present` reuse that same union-and-resolve-once shape, or does its
  touchless, no-value nature (an assertion, not a value to hold) mean it belongs somewhere
  else in the precheck?
- **What does a multi-applet device with only one applet plugged in via a hub/passthrough
  report?** Out of scope if the ecosystem survey says this cannot happen; worth a line either
  way rather than silence.

# Tasks
- [x] Decide the target kind / verb shape core asks a device plugin through -- a
      **targetless verb**, not a target kind, answering a **tri-state** for the serial it
      is handed (ADR-0069)
- [x] Confirm the PIV-side serial-enumeration call against the pinned `ykman`, the way
      `resolve_identifier`'s OpenPGP path was confirmed against a live card -- confirmed,
      and the answer was negative in a useful way; see the Outcome
- [x] Write the ADR -- [ADR-0069](../../docs/adr/0069-presence-is-a-targetless-device-verb-answering-a-tri-state.md)
- [x] Hand `card-present`'s implementation item in `02` back, unblocked

# Outcome

Settled in a grilling session; the mechanism is ADR-0069 and `02`'s item is unblocked.

The `ykman` half was verified empirically rather than from `--help`, inside the isolation
harness against the double:

```
$ ykman list --readers
Virtual PCD 00 00
Virtual PCD 00 01
$ ykman list --serials
                       # nothing. exit 0.
```

`ykman list --serials` exists in the pinned `ykman 5.9.2` and is the obvious candidate, and
it is the wrong one twice over. It enumerates *devices* rather than answering for the card
in a named reader, which is what every other hardware call this project makes does
(`oct --card <ident>`, `ykman -r <reader>`); and against the double it prints nothing, because
`reader/client.py` deliberately does not reproduce Yubico's PID/ATR allowlisting, so `ykman`
sees the vpcd slots as readers but not as YubiKeys. An empty list is indistinguishable from an
absent token, which is precisely the ambiguity ADR-0068 exists to kill -- hence the tri-state
in ADR-0069, and hence [[plan/00-archive/07-hardware-simulation/07-the-reader-wears-a-yubikey-atr]],
which this session filed as the prerequisite for testing the PIV half at all.

The multi-applet-over-a-hub question in the section above answered itself once the shape
did: a tri-state is asked per (device, serial) and each applet family answers with its own
reader-scoped primitive, so a device presenting one applet and not another is reported by
whichever plugin path is asked, with no cross-applet claim to get wrong.
