---
tags:
  - type/plan/task
  - scope/plugin/pgp
status: todo
blocked-by: []
---

`modules/plugins/_schema/pgp.nix` accepts `touchPolicy = "Fixed"` alongside `Off`, `On`, and
`Cached`, with no comment distinguishing it and nothing anywhere that treats it differently.
Grepping the plugin for `Fixed` finds only the enum itself and ADR-0066's listing of `oct`'s
vocabulary -- no refusal, no warning, no diagnostic, no mention in any docstring.

That makes it the only value in the schema's touch-policy vocabulary the operator cannot take
back. The other three are policy choices; this one is closer to a destructive operation, and
cryptid currently accepts it as silently as the rest.

This is a general landing-validation concern rather than something the agent-identity work
depends on. It is filed here because that work is what surfaced it.

> [!NOTE]
> ADR-0009 already establishes that plugins report destructive actions, and ADR-0073
> establishes that diagnostics are named and levelled individually by the operator. A named
> diagnostic alongside `sole-certifier` and `rotation-overdue` is the shape that fits; an
> outright refusal is probably wrong, since `Fixed` is a legitimate posture for a key the
> operator genuinely never wants to loosen.

# Tasks
- [ ] Confirm `Fixed`'s semantics against `oct`'s own documentation rather than inherited
      assumption -- specifically whether reverting requires regenerating the key, resetting
      the applet, or is impossible outright
- [ ] Decide whether `age`'s PIV vocabulary has an equivalent one-way value, or whether this
      is unique to the OpenPGP applet
- [ ] Add a named diagnostic so a `Fixed` landing is surfaced at plan time rather than
      discovered after the fact
- [ ] Confirm whether `plan`'s destructiveness reporting (ADR-0009) should also name it, since
      applying it forecloses a future change the operator may not have considered
