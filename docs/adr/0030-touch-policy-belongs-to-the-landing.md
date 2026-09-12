---
status: accepted
---

# Touch policy belongs to the landing, not to the applet

No applet has an applet-wide touch policy: `oct`'s three key slots each report and set it independently, `age-plugin-yubikey` takes it per generated identity, and `ssh-keygen` takes it per credential. It is therefore declared on the landing in the applet's own vocabulary, and cryptid knows a landing has a touch policy only well enough to ask the owning plugin how many touches it implies. Keeping it on the device block as a default the landing overrides was rejected, because it would invent a two-level resolution the hardware has no notion of and would write policy to slots cryptid was never told to touch.
