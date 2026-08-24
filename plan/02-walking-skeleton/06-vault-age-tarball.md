---
tags:
  - type/plan/task
  - scope/core/vault
status: todo
spec: []
blocked-by:
  - "[[plan/02-walking-skeleton/05-vault-interface-and-luks]]"
---

The age-encrypted-tarball backend, behind the same interface. Recovery is
`age -d vault.age | tar x` — one pipeline, no loop devices, no device-mapper, no root, no
FUSE, composing with a tool already in the stack.

This is in the skeleton on purpose, and the reason isn't the backend. It's that a second
implementation is the only thing that proves the interface isn't quietly LUKS-shaped, and
`principles.md` is explicit that abstractions earn their place at the second or third
concrete case. Finding out later that `open` silently assumes a mountpoint is much more
expensive than finding out now.

`state.md` records LUKS as the default for its maturity and age as live behind the same
interface, not a fork in the road. Both are shipped; `vault.provider` picks.

> [!IMPORTANT]
> age's passphrase mode uses an scrypt recipient, and age refuses to combine an scrypt
> recipient with any other recipient — so passphrase mode is *inherently* exclusive, which
> happens to satisfy the passphrase-only invariant exactly. **Verify this against the
> pinned version** rather than trusting the summary; that verification belongs in
> `selftest`.

> [!NOTE]
> Whole-file rewrite on every `close`, with no partial access. That is exactly the risk
> the temp-area-then-commit pattern in
> [[plan/02-walking-skeleton/04-app-home-and-generations]] already covers — confirm it
> actually does, under an interrupted `close`.

# Tasks
- [ ] age-tarball backend implementing the identical verb set
- [ ] scrypt-exclusivity verified against the pinned age, and asserted in `selftest`
- [ ] `vault.provider` selects between the two, enum derived from composed backends
- [ ] Interrupted `close` leaves the previous vault intact
- [ ] Any LUKS-shaped assumption found in `05` hoisted out of core and fixed
