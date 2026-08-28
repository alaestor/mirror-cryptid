---
tags:
  - type/plan/task
  - scope/yubikey
status: todo
---

Teach `hardware-double/reader/client.py` to present a YubiKey-shaped ATR, so `ykman`
recognises the double as a token rather than only as a reader.

Measured, not assumed -- inside the isolation harness, against the double:

```
$ ykman list --readers
Virtual PCD 00 00
Virtual PCD 00 01
$ ykman list --serials
                       # nothing. exit 0.
```

`client.py`'s docstring currently states the *opposite* as a deliberate choice ("this double
has no reason to reproduce Yubico's PID/ATR allowlisting"). That was correct while the double
served `oct`, which addresses cards by ident. It is not correct now that the `ykman`-shaped
paths need testing -- `age`'s PIV landing, and the PIV half of
[ADR-0069](../../docs/adr/0069-presence-is-a-targetless-device-verb-answering-a-tri-state.md)'s
presence verb. Correct the docstring rather than merely extending it: the reason has changed,
and a stale rationale left in place is the drift this project exists to avoid.

# Tasks
- [ ] An ATR (and whatever else `ykman`'s discovery keys off) that `ykman` accepts, verified
      by `ykman list --serials` reporting the declared serial inside the harness
- [ ] `client.py`'s module docstring corrected, stating what changed and why
- [ ] The reader self-test grows a claim for it, alongside the existing `oct` claims
- [ ] Unblocks the PIV half of [[plan/09-hardware-credentials/02-landings-in-schema-and-core]]
