---
tags:
  - type/plan/task
  - scope/core
status: todo
blocked-by:
  - "[[plan/13-deployment-projection/01-grilling-the-projection]]"
blocked-by:
  - "[[plan/09-hardware-credentials/11-outputs-become-dispatchable]]"
---

Build the `rekey` plugin: secret material plus a target public key in, a new rekeyed secret
out, as an `outputs` target dispatched by `mechanism`.

`docs/plugins.md` had already reasoned this shape out before ADR-0071 formalised it. The
mechanism kind is the only one licensed to touch `secret`-class material outside its own
credential type, which is exactly what this operation does.

# Tasks
- [ ] `mkCryptidPlugin` package: executable plus schema module, `pname =
      cryptid-plugin-rekey` (ADR-0041)
- [ ] Schema module: what a rekey declares -- source artifact, recipient set, and whatever
      the target format needs
- [ ] `describe`/`plan`/`apply`/`probe`/`export`/`recover`/`proof` for an output target
- [ ] `proof`: the rekeyed secret decrypts back to the material it claims, for a recipient in
      the declared set -- the joint operation that makes this provable rather than hopeful
- [ ] `recover`: how the host operator opens it with cryptid gone
- [ ] The rekeyed secret is generation-numbered and garbage-collected like any artifact
- [ ] Ask before adding `rekey` to `AGENTS.md`'s scope vocabulary
