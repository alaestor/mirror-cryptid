# Usage Guide

The document a new operator should read before running cryptid against anything real:
the environment it wants, the threat model in plain operator terms, and what it
explicitly will not protect you from.

## Surface

**Owns:** the recommended operating environment, an operator-facing translation of
[threat-model.md](threat-model.md), and the boundary of what cryptid defends against.

**Defers:** the asset inventory and adversary list themselves, which stay authoritative
in [threat-model.md](threat-model.md). Which credentials exist and why →
[protocol.md](protocol.md). What simulated hardware can and cannot prove before you ever
touch a real token → [tooling.md](tooling.md#simulated-hardware-and-what-it-may-not-prove).

---

## The environment cryptid wants

Run cryptid from an offline, ephemeral machine. The intended target is a live ISO booted
for the session and discarded after. Two things follow from that, and both are load-
bearing rather than advice you can skip:

- **The network is off.** Nothing cryptid does needs one, per the recovery invariant
  below, and a machine with no network path has nothing to leak to.
- **The state is disposable.** Everything the session produces beyond the app home
  directory (tool homes, working files) lives on tmpfs and vanishes at reboot. If a step
  ever asked you to trust that some directory would still be there next time, that would
  be a bug, not a workflow.

If you cannot boot the ISO, the second-best option is a machine you are willing to wipe:
short session, vault opened only for as long as the operation takes, closed again before
you do anything else on that machine. The vault being open is the one moment secret
material is readable by anything running as you (see "plaintext exposure" below) — the
shorter that window, the smaller the exposure.

Recovery, separately, needs only two things and neither of them is this environment: the
vault passphrase and a copy of the app home directory. That is deliberate — see the
recovery invariant in [threat-model.md](threat-model.md#invariant-the-recovery-floor) — so
losing the offline machine itself is never the failure that matters.

## The threat model, in operator terms

Full detail lives in [threat-model.md](threat-model.md); this is the version you actually
need while running the tool.

**What cryptid is built to survive:**

- **Your daily-driver laptop gets compromised.** This is the whole reason credentials are
  hardware-backed and non-exportable — a compromised laptop should yield nothing reusable,
  because the private key never left the token.
- **Someone steals the disk or the app home directory.** They get an encrypted vault and
  no passphrase. Without the passphrase the vault is inert.
- **The media is lost or destroyed.** Fire, theft, a dropped drive. This costs you
  availability, not confidentiality — restore from a backup copy of the app home
  directory and the passphrase, same as any disaster recovery.
- **You make a mistake.** Wrong key deployed, material overwritten, a revocation missed.
  Historically the most likely failure by far, and most of the architecture (generations,
  `verify`, declared-vs-observed drift) is aimed at catching this before it costs you
  anything.

How bad a compromise turns out to be comes down to one thing: the vault passphrase.
Everything below it in [threat-model.md](threat-model.md#assets)'s asset table is either
non-exportable (lives only on a token) or cheaply replaceable (re-provision, re-publish,
push a new pubkey). The passphrase is the one thing that, if it leaks, means everything
the vault holds is exposed at once. It is the only secret cryptid asks you to remember,
and it is worth more than that convenience implies.

## What cryptid does not defend against

Stated up front rather than discovered the hard way:

- **Coercion.** If someone can compel you to type the passphrase, no amount of encryption
  helps. There is no duress key, no hidden volume, no plausible deniability anywhere in
  this design. If that threat is real for you, the mitigation has to be procedural
  (who knows the passphrase, under what circumstances), not something cryptid can supply.
- **A well-resourced, targeted state adversary.** Out of scope by design decision, not
  oversight.
- **Supply chain and firmware.** Cryptid trusts the YubiKey's firmware, `cryptsetup`/`age`,
  the Sequoia stack, and nixpkgs, with no attestation chain beyond what the token itself
  offers. A compromised token or a backdoored dependency is not something this tool can
  detect.
- **Anyone reading the passphrase off your screen, shoulder, or history.** Standard
  operational hygiene applies: don't type it where it echoes to a shell history, don't
  paste it where it's logged.
- **Plaintext exposure while the vault is open.** While unlocked, secret material is
  readable by anything running as you. Short sessions and an offline, ephemeral machine
  are the actual mitigation for this, which is why the environment section above matters
  rather than being a suggestion layered on top of a tool that already handles it.

None of this is a promise cryptid quietly breaks. It is the boundary the design accepted
on purpose, named so you can plan around it rather than assume it isn't there.

## Touch policy, and what simulated hardware never proves

If you run cryptid's conformance suite against the simulated double
(`conformance-simulated`) and see a landing's `apply` or `export` come back
`nonconformant` on a step involving touch, that is expected, not a bug report waiting to
happen. No double has a button: touch *enforcement*, attestation against Yubico's roots,
real entropy, and firmware behaviour are recorded as uncoverable by any simulator, listed
in full in [tooling.md](tooling.md#simulated-hardware-and-what-it-may-not-prove). The
honest complement is running the real thing against real hardware at least once, which is
exactly what the acceptance milestone's live-fire task exists to do.

If you hit one of these failures locally and cannot tell whether it's a known simulation
gap or a real regression, check the list in `tooling.md` first before filing anything.
