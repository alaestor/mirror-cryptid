# The hardware double implements P-256 itself, and never handles real key material

`hardware-double/responder/piv.py` answers GENERATE with an empty `7F 49 00` and stores no
certificate object, so nothing that actually generates a PIV key can be exercised against
the double -- which is what strands `age`'s landing and its `--pin-policy once` behaviour
with no simulated coverage at all. Closing that gap means pure-Python P-256 point arithmetic
and ECDSA signing, because the double carries `dependencies = []` deliberately. **It is
written, under guardrails, inside the double.**

The guardrails are the decision, not a caveat on it:

- It lives only under `hardware-double/`, and is never importable from `src/cryptid/`.
- Its docstring states plainly that it is not constant-time, is not hardened against any
  side channel, and must never be given real key material.
- The keys it produces belong to a simulated card that exists for the length of one test.

The instinct to flag "implement ECDSA" for authorization is right in general and points the
wrong way here. This code's whole job is to be a convincing fake for a key nobody trusts;
the risk it carries is not that the arithmetic is imperfect but that someone later mistakes
it for cryptid's own. That is a naming and placement problem, addressed above, and it is
cheaper than the alternative -- leaving a real behaviour in a credential plugin's landing
path permanently unverifiable in simulation, on a project whose stated standard is that
tool behaviour is confirmed empirically rather than reasoned from `--help`.

The same session's second finding belongs with it: `ykman` sees the double's vpcd slots as
readers but not as YubiKeys, because `reader/client.py` deliberately does not reproduce
Yubico's PID/ATR allowlisting. That choice was correct when the double served `oct`, which
addresses cards by ident; it is not correct now that `ykman`-shaped presence and PIV
operations need testing. The reader learns a YubiKey-shaped ATR, and `client.py`'s docstring
-- which currently states the opposite as a deliberate design choice -- is corrected rather
than merely extended.

**Considered:** relaxing `dependencies = []` for the double and using a vetted library.
Rejected -- the zero-dependency posture is what makes the double trivially auditable and
buildable, and the benefit is small for code that signs nothing real. **Considered:**
leaving the gap and marking the behaviour verifiable only against real hardware. Rejected --
it puts a permanent hole in the simulation layer
[ADR-0052](0052-simulated-hardware-is-layered-at-the-applet-boundary.md) exists to provide.
