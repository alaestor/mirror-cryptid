# Touch policy belongs to the landing, not to the applet

[schema.md](../schema.md) carried `devices.<name>.provision.<applet>.touchPolicy`, describing
touch policy as an applet-wide setting applied at provisioning time. No applet works that
way. `oct` reports and sets a `touch_policy` independently inside each of `signature_key`,
`decryption_key`, and `authentication_key`; `age-plugin-yubikey` takes `--touch-policy` per
generated identity; `ssh-keygen` takes `-O verify-required` and `-O no-touch-required` per
credential. Touch policy is a property of a key on a slot, and there is no applet-wide
setting on any of the three to declare.

So the field is removed from the device block and declared on the **landing** instead, inside
its plugin-owned `config`, in the applet's own vocabulary — `oct`'s `Off`/`On`/`Fixed`/
`Cached`, `age-plugin-yubikey`'s `always`/`cached`/`never`, SSH's booleans. Cryptid invents no
vocabulary over an applet's settings, and knows a landing has a touch policy only well enough
to ask the owning plugin how many touches it implies.

**Considered:** keeping the applet field as a default the landing overrides. Rejected — it is
a default, which [ADR-0005](0005-no-protocol-level-defaults.md) rules out, and it invents a
two-level resolution the hardware has no notion of. **Considered:** keeping it on the applet
only and having the plugin write it to every slot. Rejected — that makes cryptid write policy
to slots it was not told to touch, which is
[ADR-0055](0055-cryptid-touches-only-the-applets-it-was-told-to-touch.md)'s prohibition one
level finer than that ADR states it.

## The consequence: the touch drumbeat becomes checkable

`plan`'s binding touch count is computed from the declared touch policy, which is only
meaningful because the declaration now sits at the same granularity the hardware does. And
the observed policy reads back for free and without a PIN — `oct status` carries it per slot.

A landing whose token has drifted to `touch_policy: Off` is therefore a `probe` finding:
cryptid announced two touches where the token would have asked for none, which is a real
security regression that nothing previously was positioned to notice. The plugin returns it
as a `Finding` under [ADR-0038](0038-judgment-follows-scope.md), since touch policy lives in
the landing's `config` and judgment follows scope. Under the rejected applet-wide spelling
there would have been nothing per-slot to compare against.
