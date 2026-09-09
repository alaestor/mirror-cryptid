---
tags:
  - type/plan/task
  - scope/yubikey
status: done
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
- [x] An ATR (and whatever else `ykman`'s discovery keys off) that `ykman` accepts, verified
      by `ykman list --serials` reporting the declared serial inside the harness -- the ATR
      itself already carried the YubiKey 4 historical bytes `oct` needed (an earlier
      session's work); what `ykman` actually keys off, confirmed by reading
      `ykman/pcsc/__init__.py` directly rather than guessing, is the PC/SC reader's own
      *name* containing `"yubico yubikey"` case-insensitively -- not the ATR at all. Renamed
      the vpcd `FRIENDLYNAME` (`flake-module.nix`'s `readerConfDir`) to
      `"Yubico YubiKey OTP+FIDO+CCID"`, and added `OtpApplet`
      (`hardware-double/responder/otp.py`) so `ykman`'s own device-info fallback
      (`yubikit.support._read_info_ccid`, which tries the Management applet -- left
      unimplemented, so it fails over -- then the YubiOTP applet) finds a serial rather than
      raising. Verified empirically inside the harness: `ykman list --serials` reports
      `12345678`; `ykman -r ... piv access change-pin`/`piv info` still round-trip
      unaffected.
- [x] `client.py`'s module docstring corrected, stating what changed and why
- [x] The reader self-test grows a claim for it, alongside the existing `oct` claims -- a
      new `ykman list --serials` claim, addressing no reader by name at all (unlike every
      other claim in the file), run against the real double via
      `hardware-double-reader-self-test`; all four claims pass.
- [x] Unblocks the PIV half of [[plan/00-archive/09-hardware-credentials/02-landings-in-schema-and-core]]

# Note, found in passing, not this task's scope
`age-plugin-yubikey --list` still fails against the double even after the above
(`PC/SC error: requested protocols incompatible protocol currently in use with the smart
card`), reproducing before any GENERATE/PUT DATA step. This is a protocol-negotiation
mismatch, not a naming/serial one: the double's ATR implies T=0 only (no TD byte naming
T=1), and the `yubikey` Rust crate `age-plugin-yubikey` is built on most likely requests
T=1 specifically (real YubiKeys negotiate T=1), which `pcsc`/`pcsclite` reports as this
exact mismatch. Fixing it means the ATR itself declaring a second (T=1) protocol, a real
change to `client.py`'s `ATR` constant and possibly to how `Card` frames replies -- out of
this task's own checklist, flagged for whoever next needs `age-plugin-yubikey` testable
against the double.
