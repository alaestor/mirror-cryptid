---
tags:
  - type/plan/task
  - scope/ssh
  - scope/nix
status: done
blocked-by: []
---

Give the double a fourth applet, so `ssh-keygen -t ed25519-sk` can enroll against it the way
`oct` and `ykman` already drive the OpenPGP and PIV ones. This reopens a decision rather than
extending an existing one: [ADR-0052](../../docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary.md)
put "FIDO2 applet state" on the list of things **neither tier may prove**, and
[[plan/00-archive/09-hardware-credentials/05-ssh-on-the-fido2-applet]] carries a `> [!CAUTION]` saying
so in as many words -- *"Do not extend the tier-two rig for this; if a claim here turns out
to need tier two, that is a finding worth reopening ADR-0052 for, not a thing to quietly
build."* This task is that reopening, in the open. **The ADR half is already done**: the exclusion
turned out to be a defect rather than a judgement call -- it silently equates FIDO2 with
CTAP-over-USB-HID, and CTAP2's second standard transport is ISO 7816 over PC/SC, which is
what tier two already runs on. ADR-0052's FIDO2 bullet is struck in place and carries a
"the FIDO2 transport" amendment holding the evidence. Read that amendment before this
file; it is the authority, and this task is its execution.

## Why now: the fixture stops here

`nix run .#schema-simulated -- tests/schema/valid/protocol-v0.1.0.nix` now gets through every
PGP and PIV target in the fixture -- device secrets provision, the DEC landing round-trips a
real decryption -- and stops on exactly one line:

```
cryptid-plugin-ssh: ssh-keygen -t ed25519-sk -N '' -C alice/card-login/yubikey-primary
  -f .../key -O application=ssh:alice -O resident failed:
  Key enrollment failed: device not found
```

That is the last uncovered path in the operator's own protocol, and it is uncovered for a
reason ADR-0052 stated in 2025 and that this task's own spike should test rather than inherit.

## What changed since ADR-0052 said no

The ADR's reason was transport, not applet: *"The only non-browser CTAP2 double is beta,
unpackaged, and works by presenting a virtual USB device, so it is out of reach of a sandboxed
check."* That is a true statement about **CTAP-over-USB-HID**, and it silently assumes HID is
the only way in. It is not. libfido2 has a second transport, and the one already in this
repository's closure is built with it:

```
ldd libfido2.so.1.17.0        ->  libpcsclite.so.1
nm/strings                     ->  fido_pcsc_manifest, "pcsc://", A0 00 00 06 47 2F 00 01
ldd openssh/libexec/ssh-sk-helper -> that same libfido2.so.1
```

So the *pinned, unmodified* `ssh-keygen` that cryptid already invokes reaches FIDO2
authenticators over **PC/SC** -- CTAP2 framed in ISO 7816 APDUs (`NFCCTAP_MSG`), selected by
the FIDO applet's registered AID -- which is precisely the transport the double already
provides, and has provided since [[plan/00-archive/07-hardware-simulation/06-the-virtual-reader]].
Confirmed empirically inside a live harness: with `hardware-double-harness` and
`hardware-double-reader` both running, `oct list` answers `F5F5:00BC614E` (the reader is up,
the card is visible to PC/SC) while `fido2-token -L` lists nothing at all -- because the
responder answers no FIDO AID, not because libfido2 cannot see the reader.

That reduces the whole "virtual USB device" obstacle to **one more applet in
`hardware-double/responder/`, dispatched by one more AID in `hardware-double/reader/client.py`**,
alongside `OpenPGPApplet`/`PIVApplet`/`OtpApplet`. It is the same shape of work as
[[plan/00-archive/07-hardware-simulation/10-the-openpgp-responder-answers-put-data-import]], against a
different spec.

> [!CAUTION]
> **The spike below is a gate, not a formality.** "libfido2 links libpcsclite and knows the
> AID" is not the same claim as "`ssh-keygen`'s internal provider enumerates PC/SC devices,
> and will enroll against one." `fido_dev_info_manifest` may gate the PC/SC manifest behind a
> build flag, an environment variable, or a device-count heuristic that a bare `-L` does not
> reveal. Settle that with a stub that answers `SELECT` and nothing else, before writing a
> line of CTAP2. If it turns out `ssh-keygen` never consults the PC/SC manifest, the finding
> is worth writing down and the rest of this task is `dropped`, not worked around -- and
> ADR-0052's amendment gains a third paragraph saying which of its claims survived, since
> the struck text does not come back either way. The old reasoning is wrong independently
> of whether the new approach works.

## Fidelity, stated up front

Whatever this proves, it is not what a real token does over USB. Recorded here so the
amendment can quote it rather than invent it:

- **The transport is NFC, the real one is HID.** This double would prove CTAP2 *semantics* --
  that a `makeCredential` produces a credential the matching `getAssertion` can sign with --
  and nothing about libfido2's HID framing, report sizes, or keepalive behaviour, which is the
  path a real YubiKey actually takes. A `-sk` enrollment that works here can still fail on
  metal for a transport reason.
- **Touch remains unproven, but for a new reason.** ADR-0052's touch gap was "no Java Card API
  reaches GPIO." A bespoke applet has no such constraint -- it *could* model touch as a
  controllable event, which the ADR itself named as the bespoke route's one advantage. Whether
  to do so is a scope question for a follow-on task, not this one; what must not happen is
  the gap silently changing character without the ADR noticing.
- **No attestation against Yubico's roots**, unchanged.

## Sizing

This is bigger than any single task in this segment. The checklist below is staged
deliberately: stage 1 is a timeboxed spike that can kill the whole idea cheaply, stage 2 is
the ADR and docs work that must precede any build, and stage 3 is scoped only well enough to
be filed as its own task(s) once stage 1 reports. Do not treat stage 3's single line as an
estimate of stage 3's size.

# Tasks

## Stage 1 -- the spike (timeboxed; two sessions)

- [x] Stub a `CTAPApplet` that answers **only** `SELECT` of AID `A0 00 00 06 47 2F 00 01` with
      `U2F_V2`/`FIDO_2_0` and `SW_OK`, wire its AID into `reader/client.py`'s existing
      `_aid_matches` dispatch beside `_OPENPGP_AID`/`_PIV_AID`/`_OTP_AID`, and confirm
      `fido2-token -L` inside a live harness now lists a `pcsc://` device where it currently
      lists nothing.
- [x] Confirm the same for `ssh-keygen` itself, which is the claim that actually matters:
      `ssh-keygen -t ed25519-sk` should get *past* `device not found` and fail on a missing
      CTAP2 command instead. Check whether `SSH_SK_PROVIDER`/`-w` is needed or whether the
      built-in provider suffices -- the built-in one links the PC/SC-enabled libfido2, so it
      should, but confirm rather than assume.

The spike passed on 2026-09-04. Inside the live harness, `fido2-token -L`
listed `pcsc://slot0`. Pinned `ssh-keygen -t ed25519-sk` selected that device
and failed at unimplemented `makeCredential` with `FIDO_ERR_INVALID_ARGUMENT`,
not `device not found`. The built-in provider worked. No `SSH_SK_PROVIDER` or
`-w` was needed.
- [ ] If either answers no: record why, in this file, with the evidence; mark this task
      `dropped`; leave ADR-0052 and plan/09/05's caution standing, strengthened by a second
      independent finding rather than weakened.

## Stage 2 -- the decision, written before the build

- [x] Amend ADR-0052 in place (accepted ADRs are correctable, not immutable) with a second
      amendment beside the applet-rig one: the PC/SC/NFC transport finding, what it moves off
      the "neither tier may prove" list (FIDO2 applet state, conditionally), what stays on it
      (HID framing, attestation roots, real entropy), and the touch gap's change of character
      from "impossible" to "modellable, not yet modelled" -- done, ahead of the spike rather
      than after it, because the defect is in the *reasoning* and is demonstrable from the
      closure alone (`ldd`, `fido_pcsc_manifest`, the AID, and `oct list` answering where
      `fido2-token -L` does not). What the spike settles is whether the correction is
      *sufficient* to make `ssh-keygen` enroll, not whether the original text was wrong.
- [x] Reconcile every place the old ruling is written down, so the tree stops disagreeing
      with itself: `docs/tooling.md`'s coverage table (line ~295, "out of reach of a sandboxed
      check ... SSH resident keys get tier one only"), `docs/plugins.md`'s ~line 463 ("no
      FIDO2 double"), this segment's own `README.md` ("not jCardSim at all -- virtual
      authenticator"), and [[plan/00-archive/09-hardware-credentials/05-ssh-on-the-fido2-applet]]'s
      `> [!CAUTION]` callout, which should point here rather than forbid what is now filed --
      all four done. `tooling.md`'s uncoverable row is not deleted but *replaced*: "CTAP2 over
      USB HID" is the claim that survives, since the double is reached over the contactless
      binding. `plugins.md`'s `ssh-landing.json` stays `skipped`, now stated as "for now"
      rather than "forever". 09/05's callout is demoted `CAUTION` -> `NOTE` and points here;
      what that task shipped is untouched.
- [x] Say plainly in `docs/tooling.md` what a green `-sk` enrollment against the double does
      and does not license, in the same voice the table's other rows use -- the NFC/HID split
      above is the honest version and belongs where an operator reads it, not only in an ADR
      -- done, as that table's replacement FIDO2 row. Note the touch row needed no change:
      it already argues from "a double can be written to pretend, which proves only that we
      wrote it that way", not from the Java Card GPIO limit the ADR used, so it survives the
      amendment intact.

## Follow-on work

Stage 1 proved the PC/SC path. The responder is split so its protocol,
credential, PIN, and fixture claims can fail independently.

- [[plan/00-archive/07-hardware-simulation/17-the-ctap2-applet-answers-get-info]]
- [[plan/00-archive/07-hardware-simulation/18-the-ctap2-applet-enrolls-and-uses-resident-credentials]]
- [[plan/00-archive/07-hardware-simulation/19-the-ctap2-applet-enforces-user-verification]]
- [[plan/00-archive/07-hardware-simulation/20-the-simulated-fido2-landing-closes-the-fixture]]

- [ ] `CTAPApplet` proper: `NFCCTAP_MSG` (`INS '10'`) framing and CBOR request/response
      bodies for `authenticatorMakeCredential` (`0x01`), `authenticatorGetAssertion` (`0x02`),
      and `authenticatorGetInfo` (`0x04`), verified against the CTAP2 specification and
      libfido2's own source the way the OpenPGP applet was verified against `openpgp-card`'s
      -- real Ed25519 via `cryptography` per ADR-0074, not canned bytes.
- [ ] Resident (discoverable) credentials: the `-O resident` half of the fixture's own
      landing, plus whatever `ssh-keygen -K` needs to download them, which is the operation
      [[plan/00-archive/09-hardware-credentials/06-recover-for-token-resident-material]] leans on.
- [ ] `-O verify-required`: `authenticatorClientPIN` (`0x06`), which is its own body of work
      (pinUvAuthProtocol's ECDH + AES-CBC + HMAC). Confirm first whether the fixture needs it
      or whether the landing's declared config can be exercised without a PIN at all.
- [ ] Whether `ssh-keygen` validates the attestation statement it receives on enroll, and if
      so what the applet must produce to satisfy it -- unknown, and cheap to answer with the
      stage-1 stub in hand.
- [ ] Close the loop: `nix run .#schema-simulated -- tests/schema/valid/protocol-v0.1.0.nix`
      reaches `alice/card-login/yubikey-primary` and lands it, which is this whole task's
      reason for existing.
