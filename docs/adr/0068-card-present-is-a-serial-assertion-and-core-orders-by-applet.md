# `card-present:` is a serial assertion, and core orders an invocation by applet

Two decisions about the same object — core's precheck and scheduling of a hardware
invocation — that are separate rules and one mechanism.

## `card-present: <device>` means *that* token

`requires:` names a device record, and a device record's distinguishing fact is its `serial`.
Satisfying `card-present: yubikey-primary` therefore means the token in the reader reports
the serial that record holds, not merely that some token is in some reader.

The failure this closes is the quietest one available. A wrong-token `apply` lands a
credential somewhere the operator will never look for it; a wrong-token `probe` reports a
healthy credential as missing. Both are indistinguishable from success or from ordinary
absence unless something checks. The check is cheap, touchless, and needs nothing new: serial
enumeration is already in the device plugin's surface, and core already resolves requirement
strings against the `deviceSecrets` namespace
([ADR-0060](0060-a-pin-requirement-names-a-device-secret-and-a-role.md)).

It also gives a matching rule for read-only verbs. `probe` on an applet cryptid does not
provision may need a PIN it does not hold, and `verify` must stay touchless *and* promptless —
so such a `probe` answers `exists: null` rather than prompting. "Unable to look" and "missing"
are different facts, which is what that tri-state exists for.

## Core orders by (device, applet)

`age-plugin-yubikey`'s `--pin-policy once` cache is cleared by using a different applet on the
same token, because switching applets closes the PIV session. So a multi-target invocation that
interleaves an `age` target and a `pgp` target on one token re-prompts mid-run, breaking the
"prompt once, then a predictable drumbeat" promise — through no plugin's fault, since
`requires:` is a manifest of totals and no plugin can see what else is in the invocation.

Core therefore groups every target on one applet together before moving to the next. It needs
no new declaration: a `pin:` requirement already names a device secret, and hence an applet.
This is scheduling, not policy — it never changes *what* runs, only the order, and the order is
otherwise unconstrained, so it is the kind of cross-plugin sequencing the plugin contract
already assigns to core.

Where ordering cannot save the cache — a target that genuinely spans applets — core caches the
resolved PIN and hands it onward exactly as it would a value read from a provisioned applet's
device secret. A broken touch cache costs an operator a touch; a broken PIN cache costs them
fifty PIN entries, and the material is already held in memory for the invocation's duration
either way.
