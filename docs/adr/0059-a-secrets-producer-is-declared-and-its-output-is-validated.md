# A secret's producer is declared, and its output is validated

Some device secrets an operator types daily and wants to choose; some are 24 bytes and
nobody types them from memory. The legacy scripts drew that line themselves — prompting for
the PIV and FIDO PINs, generating the admin PIN, reset code, and PUK — and drawing it inside
cryptid would be exactly the policy [ADR-0005](0005-no-protocol-level-defaults.md) says
cryptid does not get to choose. Offering a fixed enum of generators is the same mistake in a
smaller box: nobody diceware-generates a digits-only PIN, and any list we ship is a list
somebody's requirements fall outside of.

The way out is that the applet is already imposing a contract. A PIV PIN is 6–8 digits, an
OpenPGP PIN is 6 or more characters, a PUK is 8 digits, a management key is 24 bytes. That
is the applet spec, not policy, and the plugin has to validate against it regardless of
where a value came from — a prompted PIN violates it as easily as a generated one.

So the **plugin publishes the constraint** and the **operator declares the producer**. Two
spellings and no third:

```nix
pins.user  = { prompt = true; };
pins.admin = { command = [ "diceware" "-l" "effshort2" "-d" "-" "-n" "5" ]; };
pins.puk   = { command = [ "sh" "-c" "tr -dc 0-9 </dev/urandom | head -c 8" ]; };
```

Argv rather than a shell string, so there is no implicit shell and the command appears
verbatim in `plan` before the operator agrees to anything. Stdout is read from a pipe, never
disk, and **validated against the constraint before it goes near the token**. There is no
default: an unselected producer is refused, so the operator's split is always explicit and
the legacy split is one valid spelling of it rather than something inherited silently.

An unselected producer is refused at evaluation time, where it is visible. A
*non-conforming* one cannot be: a `command` producer has no output until it runs, and it
can only run once,
since entropy spent twice is two different PINs and there is no running it for `plan` and
again for `apply`. So core runs each producer exactly once, while it is satisfying the
interaction budget and before any verb has mutated anything, and the plugin checks what came
out against the constraint at the top of `apply`, before the first hardware call. The
guarantee that matters — nothing reaches the token unchecked, and nothing has been touched
when the refusal lands — is intact; the moment is `apply`'s first act rather than `plan`'s.
An earlier version of this ADR said `plan` time, which was written before the ordering was
implemented and could not have been true.

`prompt` is not a special case in core — it is a producer whose implementation is an
operator interaction, so it joins the drumbeat alongside touches
([ADR-0054](0054-applet-provisioning-is-declared-by-presence.md)) and mint-versus-prompt is
a distinction core never makes.

## Why this hatch, when ADR-0054 deferred one

[ADR-0054](0054-applet-provisioning-is-declared-by-presence.md) declined a free-form string
passed through to the provisioning tool. The difference is a checked contract on the output.
There, cryptid had no model of what the arguments would do, and the failure mode was an
unmodelled token. Here the producer is a pure function to a string that must match a
declared constraint, and the worst case is that `plan` refuses. The general rule, worth
stating because it will come up again: **an escape hatch is safe exactly when its output has
a checked contract.**

The constraint is a floor on format and never on entropy. A command printing `11111111`
satisfies an eight-digit constraint, and cryptid cannot tell that from randomness, nor tell
whether a producer is deterministic across runs. Cryptid also pins only its own toolchain: a
producer naming `diceware` needs `diceware` on `$PATH`, and that is the operator's concern.
This is an advanced surface with few safeguards, documented as one. An operator who echoes a
weak password gets a weak PIN, and that is the trade a hatch is.
