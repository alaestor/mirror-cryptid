---
tags:
  - type/plan/task
  - scope/plugin/pgp
status: dropped
blocked-by: []
---

> [!NOTE]
> The decision this note argues for is now recorded as ADR-0010, on evidence this note did
> not have. Read [[05-the-piv-route-is-under-test]] for what was actually measured; what
> follows is the reasoning that preceded it, kept because two of its three objections were
> wrong and the record of how is worth more than a tidy file.

The original shape of this segment put the delegate's certifying key in the YubiKey's PIV
applet, slot `9C`. The reasoning was sound as far as it went: the OpenPGP applet's SIG slot
is already occupied by the primary identity's signing subkey, the OpenPGP spec exposes no
separate certify slot, and PIV `9C` is documented by both Yubico and GnuPG as a
signing-and-certifying slot that lives independently of the OpenPGP applet.

It is recorded here as dropped rather than silently abandoned, because the supporting
evidence was good and the reason it fails is not obvious.

## Nothing cryptid ships can use a PIV key as an OpenPGP key

The `pgp` plugin drives `sq` and `oct`. Checked directly:

- `sq` has **no card surface whatsoever** -- no PIV, no smartcard, no token commands
  anywhere in its help. Sequoia cannot make an OpenPGP signature with a PIV-resident key.
- `oct` is `openpgp-card-tools`. It speaks to the OpenPGP applet, which is the applet this
  design is specifically trying to avoid.

The only implementation that bridges PIV to OpenPGP is GnuPG's `scdaemon`, which is what the
supporting research described. That path was evaluated against what this project actually
uses and rejected on three counts, one of which was later tested and withdrawn. The
rejection stands on the second, which testing strengthened.

**It makes GnuPG load-bearing.** `gpg` is already a declared tool, but for one narrow
interop job: `sq encrypt` emits a v6 PKESK that `oct decrypt` cannot read, so `gpg`
encrypts one sample during landing proof. That is a contained workaround. Making `scdaemon`
the mechanism by which the delegate certifies at all is a different proposition -- a daemon
in the critical path of every certification.

**It requires host-wide configuration, and that configuration is exclusive.** Because the
token exposes both applets, GnuPG prefers OpenPGP unless `application-priority piv` is set
in `scdaemon.conf` -- a global setting on the operator's machine, affecting every other
GnuPG consumer, set to suit cryptid. [[05-the-piv-route-is-under-test]] measured what it
actually does, and it is worse than a preference: with it set, `scdaemon` selects PIV and
never offers the OpenPGP applet at all; without it, PIV is never reached. One setting
picks exactly one of the operator's two applets, and choosing PIV would put the OpenPGP
applet their git signing depends on out of `gpg`'s reach. This is the objection the route
dies on.

**It does not, however, collide with how cryptid reaches cards.** An earlier version of
this note claimed it did, on the grounds that PC/SC access is isolated in a mount namespace
because `pcscd`'s socket path is hardcoded, and that a second long-lived daemon wanting the
same reader repeats a problem already paid for. `scdaemon` supports `--pcsc-shared` for
exactly this, and has since GnuPG 2.2.28/2.3.0. It is a hidden option, absent from both
`--help` and `gpgconf --list-options scdaemon` and documented only in `man scdaemon`, which
is why it was missed.

## The vault already solves the problem this was reaching for

The PIV detour existed because rotating host files against an *airgapped* primary is
painful. But the delegate does not need to be airgapped. An `offline`-exposure credential
lives in the LUKS vault on the operator's own machine -- not in a safe. Reissuing an agent
subkey needs an unlocked vault and one `cryptid apply`, which is precisely the ergonomics
the PIV idea was trying to recover.

The remaining honest difference is that a vault-resident certifier is extractable by host
compromise where a PIV-resident one is not. That is a real loss, and it is the right one to
accept here: the delegate is by construction the lower-assurance identity, and its
containment story is a short rotation cadence plus revocation by the primary. Spending a
daemon, a global config change, and a reader conflict to harden the key that was designed to
be revocable inverts the point of having it.

## What would reopen this

A tool that makes OpenPGP certifications from a PIV-resident key without `scdaemon`. If
Sequoia grows a card backend covering PIV, the cost side of this collapses and the decision
is worth retaking.

## A defect this surfaced

ADR-0065 states, as a justification for `age` and `ssh` publishing only `generate-on-card`:
"PIV and FIDO2 cannot import at all, so this is a fact about the applets rather than a
decision." The PIV half is **false**. `ykman piv keys import` imports a private key into a
PIV slot, and `ykman piv keys generate` offers `ed25519` among its algorithms.

The *conclusion* survives everywhere it is drawn. `ssh` publishes only `generate-on-card`
because FIDO2 genuinely cannot import; `age` publishes only `generate-on-card` because
`age-plugin-yubikey` exposes no import operation. What was wrong is the stated *reason* for
the `age` half: a limit of one tool, presented as a property of the applet.

Nothing in cryptid behaves differently for the correction. No recipe changes, no plugin
gains a capability, and `age`'s recoverability story is unaffected -- it comes from a
separate offline companion credential (`alice/laptop-age-bg` in `protocol-v0.1.0.nix`),
not from importing vault material onto a token. The cost of the defect was entirely to
future reasoning: it presents a door as walled up when it is merely unopened, which would
misdirect anyone later designing a PIV landing that wants recoverable material.

# Tasks
- [x] Correct ADR-0065's claim, splitting the `ssh` reason (the applet) from the `age` reason
      (the tool)
- [x] Correct the same claim where it is repeated in `docs/.old/schema.md`'s `recipe` row
- [x] Correct `modules/plugins/_schema/age.nix`, whose comment led with the bare applet claim
      before giving the correctly-scoped reason
