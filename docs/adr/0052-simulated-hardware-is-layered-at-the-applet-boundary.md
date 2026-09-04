# Simulated hardware is layered at the applet boundary

Everything hardware-shaped is untestable in CI without a double, and every one of those
things is a provisioning story, so the failure mode of getting it wrong is a bricked token
rather than a red test. That raises the stakes on a question a test fixture does not
usually have to answer: **what is a fake allowed to prove?** A double that quietly
overstates its fidelity is worse than no double, because provisioning code that passes
against it gets deployed against a real token exactly once.

The ecosystem does not offer a single answer. `oct`, `ykman piv`, and `ykman openpgp`
speak standard applet APDUs, so an open PIV or OpenPGP applet running in a Java Card
runtime behind `vsmartcard`'s virtual reader is a faithful target for them. Nothing
whatsoever implements Yubico's proprietary surface — `ykman config`, whole-device reset,
serial enumeration, attestation — and nothing ever will, because it is proprietary. One
mechanism cannot cover both halves; pretending otherwise leaves the destructive half
silently uncovered.

So the doubles are **layered, with the seam at the applet boundary**, and each layer is
allowed to prove different things.

**Tier one** is a recording stand-in for a pinned tool: a fake `ykman`, `oct`, or
`age-plugin-yubikey` on `$PATH` that logs argv, environment, and descriptor reads. It
proves claims about *cryptid*: that invocations are well-formed for the pinned version,
that provisioning is idempotent and correctly ordered, that a plugin refuses sensibly when
a token is absent, is the wrong serial, or is already provisioned, and that secret material
arrives by file or descriptor and never by argv or environment. This is `tests/fakes.py`'s
existing technique pointed at a different boundary. It is hermetic, needs no daemon and no
JVM, and therefore runs in `nix flake check` on every commit, gating.

Its highest-value assertion is general rather than per-test: the harness knows every secret
it minted for a fixture and fails if any of them appears in argv, in the environment, or on
disk, for *any* invocation. The legacy `yubi-reset` passes every PIN on argv
(`--admin-pin "$..."`), which is exactly what [plugins.md](../plugins.md)'s PIN-delivery
contract now forbids, and a general scan catches the case nobody thought to write an
assertion for.

**Tier two** is a real open applet — PivApplet, NeoPGP, or SmartPGP — in a Java Card
runtime, exposed through `vpcd` so the real pinned tools drive it unmodified. It proves
claims about the *token's* state machine: that an APDU sequence actually leaves the applet
holding a subkey, that a retry counter decrements, that a reset destroys keys. Fidelity is
the entire point here, which is why it uses somebody else's applet rather than ours. It
wants `pcscd` and a JDK, so it is an opt-in flake output rather than a sandboxed check,
non-gating, and its absence in CI is recorded rather than tolerated in silence.

Only `vsmartcard-vpcd` is packaged in nixpkgs; the Java Card runtime and the applets are
not, and packaging a Maven build reproducibly is the known-unpleasant part. **That effort
is timeboxed.** If it needs many patches or proves fragile, the fallback is a bespoke
applet-level double answering only the APDUs our tools actually send — cheaper, lower
fidelity, and honest about it, which is the whole subject of this decision.

**What neither tier may prove**, recorded here and in [tooling.md](../tooling.md) so it
cannot be quietly forgotten:

- **Touch enforcement.** No Java Card API reaches GPIO, so a simulated applet has no touch
  event to fire. An applet can store a touch policy; it cannot enforce one.
- **Attestation against Yubico's roots.** A double has no Yubico attestation key.
- **Real entropy** and **firmware behaviour**.
- **FIDO2 applet state.** ~~The only non-browser CTAP2 double is beta, unpackaged, and works
  by presenting a virtual USB device, so it is out of reach of a sandboxed check. SSH
  resident keys get tier one and nothing else until segment 09 knows what it would prove.~~
  **Struck as defective — see the FIDO2 amendment below.** The reasoning held only for
  CTAP-over-USB-HID and mistook one transport for the whole protocol; FIDO2 is reachable
  over PC/SC, on the reader tier two already runs.

The real-hardware complement — a manual checklist covering exactly this list — is deferred
to the first live-fire migration onto a real token, since a checklist nobody can run is not
a control.

**Considered:** one bespoke double for everything, on the grounds that two mechanisms is a
cost and a bespoke fake can model touch as a controllable event. Rejected as the primary
plan: for the applet paths, fidelity to a real applet *is* the claim, and a fake we wrote
proves our tools behave rather than that a real token does. It survives as the timebox's
fallback, where its lower fidelity would be a stated limitation rather than an unnoticed
one.

**Considered:** SoftHSM2, which is packaged and mature. Rejected — it mocks PKCS#11, and
cryptid talks to applets, not to PKCS#11. It would prove nothing cryptid does.

**Amendment (the applet rig, plan/07/03): the timebox expired before a line of Nix was
written, on the licensing question rather than the packaging one.** jCardSim itself is no
obstacle — `com.licel:jcardsim` ships a self-contained "-all" jar on Maven Central,
fetchable by URL, no Maven dependency resolution needed. The applets are the obstacle one
layer down: every open Java Card applet (SmartPGP, PivApplet, NeoPGP) compiles against the
Java Card Development Kit, which Oracle distributes only behind a click-through EULA — no
stable URL, and its redistribution terms are conditional (bundling and indemnification
obligations), not an open license. A sandboxed `nix build` has no network and could not
accept that EULA even if it did; vendoring the JCDK into this repository would carry
Oracle's redistribution terms into it. This is the same shape of problem that keeps
nixpkgs itself from packaging Oracle's JDK and shipping OpenJDK instead — except Java Card
has no OpenJDK-equivalent free reimplementation of the platform API to compile against.
That is a licensing wall, not a fragile build a patch or two would fix, so the timebox
closes here rather than after a round of trial and error against it.

Tier two is therefore the **bespoke applet-level double**, per the fallback this decision
already named: a fake speaking only the APDU subset `oct`/`ykman` actually send for the
claims tier one cannot make (a retry counter actually decrementing, a reset actually
destroying key material), built and maintained in this repository rather than borrowed.
Its lower fidelity to a real applet's state machine is the stated cost of this outcome,
not a silently discovered one. `vsmartcard-vpcd` remains the transport — the finding is
about the applet, not the reader — so a bespoke double still gets driven by the real
pinned `oct`/`ykman` over a real PC/SC virtual reader, which is the fidelity that mattered
most to begin with.

**Amendment (the FIDO2 transport, plan/07/16): the FIDO2 exclusion above was a defect, not
a judgement call, and is corrected rather than merely revisited.** The original text reads
"the only non-browser CTAP2 double ... works by presenting a virtual USB device, so it is
out of reach of a sandboxed check." Both halves are true; the conclusion does not follow
from them. It silently equates *FIDO2* with *CTAP-over-USB-HID*, and CTAP2 has a second
standard transport this decision never considered: **ISO 7816 APDUs over PC/SC**
(`NFCCTAP_MSG`, the contactless binding), which is the exact transport tier two already
runs on. The exclusion was therefore never about FIDO2 being unsimulable; it was about one
particular off-the-shelf double's packaging, generalised too far.

The correction is not speculative. In this repository's own closure:

- `libfido2` (1.17.0) links `libpcsclite.so.1` and carries `fido_pcsc_manifest`, `pcsc://`
  device paths, and the FIDO applet's registered AID `A0 00 00 06 47 2F 00 01`.
- `openssh`'s `libexec/ssh-sk-helper` — the process behind the `ssh-keygen -t ed25519-sk`
  that `plugin_ssh.landing` invokes — links *that same* shared object.
- Inside a live `hardware-double-harness`/`hardware-double-reader` namespace, `oct list`
  answers `F5F5:00BC614E` while `fido2-token -L` lists nothing at all. The reader is up and
  visible to PC/SC; libfido2 simply finds no applet answering the FIDO AID.

So the gap between "no FIDO2 coverage" and "`ssh-keygen -sk` enrolls against the double" is
one more applet in `hardware-double/responder/`, dispatched by one more AID in the reader's
existing `_aid_matches` table, beside `OpenPGPApplet`/`PIVApplet`/`OtpApplet` — the same
shape of work as every other tier-two task in segment 07, against a different specification.
No virtual USB device, no unpackaged beta, no new transport.

**What this moves off the "neither tier may prove" list:** FIDO2 applet state, conditionally
— a credential enrolled by `authenticatorMakeCredential` and asserted by
`authenticatorGetAssertion`, driven by the real pinned `ssh-keygen`, is provable the same way
an OpenPGP subkey import is.

**What stays on it, and is not weakened:**

- **HID framing.** A real token is reached over USB HID; this double is reached over NFC. The
  CTAP2 *semantics* are shared, the transport is not, so a `-sk` enrollment that passes here
  can still fail on metal for a framing, report-size, or keepalive reason. This is a narrower
  and more honest limitation than the one it replaces.
- **Attestation against Yubico's roots**, **real entropy**, and **firmware behaviour**,
  unchanged.
- **Touch enforcement**, but its character changes and the change is recorded rather than
  left to be rediscovered: the original gap was "no Java Card API reaches GPIO," an argument
  about a runtime tier two no longer uses. A bespoke applet has no such constraint and
  *could* model touch as a controllable event — this decision's own "Considered" entry named
  that as the bespoke route's one advantage. It remains **unmodelled**, which is a scope
  choice for a future task, not an impossibility.

The live-fire checklist this decision already defers to first real hardware gains one line by
this amendment rather than losing one: the HID/NFC split is exactly the kind of thing only a
real token can close.
