---
tags:
  - type/plan/task
  - scope/yubikey
  - scope/schema
status: todo
blocked-by:
  - "[[plan/07-hardware-simulation]]"
---

Settle what "declaratively provisioned token" means, and settle the secrets file: what
produces it, what reads it, what class it is, and whether it may exist in the shape the
legacy scripts used at all. This is the segment's design core and it touches the schema,
the artifact model, and the threat model at once.

## Where it stands today

Nothing is built. The design exists in pieces: `plugins.md` describes device inventory and
device secrets, ADR-0019 makes device secrets vault-resident artifacts, `state.md` puts
them at `private/yubikey/<device-name>/`, and `schema.md` shows
`devices.yubikey-primary.meta.description` in its worked example.

The legacy implementation is the useful specimen. `yubi-reset` generated PINs, applied
them to the token, and appended them to a timestamped
`<vault>/yubicodes/yubicodes.env` -- OpenPGP admin PIN, user PIN and reset code, PIV PIN
and PUK, FIDO PIN. `load-secrets` then `source`d the most recent such file, so every later
operation found the PINs already in its environment. The mechanism worked; that is why it
is worth being precise about which parts of it survive.

## On the env format, and why it is not the mechanism

The `KEY=value` shape is chosen for a stated reason: it is the format that stays
**useful outside cryptid**, by hand, with nothing installed. An operator who has to work
a token without the tool -- the case ADR-0017 binds the recovery invariant to -- can read
it, and can `source` it if that is what their situation calls for. That is what the legacy
scripts did and it worked.

What does not follow is that cryptid should reach its own PINs that way.
`docs/tooling.md` is explicit that `oct` and `ykman` take secret material **by file or
file descriptor**, and cryptid hands it over that way on purpose; a `source`d file puts
every PIN into a process environment, readable via `/proc/<pid>/environ`, inherited by
every child, one `set -x` or crash dump from a log. In an airgapped, ephemeral session
that is an acceptable trade the operator is entitled to make. It is not the trade every
operator is making, and defaults are what get inherited by people whose environment
nobody asked about.

So the split to hold while grilling -- to be argued, not assumed: **the format is
operator-facing, the mechanism is descriptor-passing.** Sourcing the file is a supported,
documented convenience with its exposure named where the operator will read it, never the
path cryptid itself takes.

## Questions to settle

- **Plugin, extension, or parallel tool?** The user's preference is a plugin or something
  plugin-shaped. Provisioning a device is not minting a credential, and `plugins.py`'s
  verbs (`describe`/`plan`/`apply`/`probe`/`export`/`recover`) were designed around
  credentials -- do they fit a device unchanged? `apply` on a device that resets a token
  is a far more destructive operation than `apply` on a credential that mints a key.
- **What does the schema declare about a token?** Inventory is name, serial, purpose
  today. Declarative provisioning needs more: applets to enable, touch policies, retry
  counters, PIN-policy settings. How much of that belongs in the schema, and what does
  ADR-0005's no-protocol-level-defaults rule mean for a field like "touch policy" where
  every value is a real security decision?
- **What is `plan` for a token, and is convergence even possible?** Some settings are
  freely changeable; some require a reset that destroys every key on the device. A
  declarative model whose only convergence path for a drifted field is "wipe the token"
  must say so out loud, in `plan`, before the operator agrees to anything.
- **Is the secrets file an artifact?** If yes it is generative, `secret`-class,
  vault-resident, versioned as a generation, and garbage-collected by the existing rules --
  which lines up neatly with the legacy timestamped files. If no, it needs its own story
  for every one of those, which is a strong argument that it is.
- **One file per token, or one file for all of them?** The legacy scheme had one file
  because it had one token. Inventory is plural by construction.
- **What is its format, and what reads it?** JSON, `KEY=value`, or something else; read by
  core, by the device plugin, or by credential plugins resolving a `requires: pin: admin`
  declaration. `plugins.md` already promises that resolution happens from the open vault
  automatically rather than by re-prompting -- this file is presumably the thing that
  promise resolves against.
- **Does it double as a recovery artifact?** A `recover` answer for a token is "here is
  the PIN and here is the `ykman` command", and ADR-0032 makes `recover` mandatory.
- **What happens on rotation?** Changing a PIN produces a new generation; the old file
  still holds the old PIN. Non-destructive bookkeeping is the model's rule, and a stale
  PIN in a readable file is exactly the kind of thing an operator would assume was
  cleaned up.
- **Is provisioning idempotent, and how does it fail mid-way?** A reset that succeeds
  followed by a PIN-set that fails leaves a token in a state no generation describes.
  ADR-0011's atomic commit is about cryptid's state; the token is outside it.

> [!TIP]
> `ykman`'s configuration surface, what is settable without a reset, and what `oct` can do
> that `ykman` cannot are external-ecosystem questions. See [[plan/README]]'s grilling-task
> convention.

# Tasks
- [ ] Read `docs/plugins.md`'s device sections, ADR-0019, `docs/state.md`'s layout,
      `docs/tooling.md`'s PIN-handling section, and the legacy `yubi-reset` /
      `load-secrets` / `list-yubicodes` scripts
- [ ] Settle whether the device plugin uses the credential verb contract unchanged
- [ ] Settle what the schema declares about a token, and what it refuses
- [ ] Settle what `plan` says when convergence requires a destructive reset
- [ ] Settle the secrets file: artifact or not, class, granularity, format, and readers
- [ ] Settle where sourcing the file is supported and where it is merely tolerated,
      and write its exposure down where the operator will actually read it
- [ ] Settle rotation and partial-failure behaviour
- [ ] ADR for declarative device provisioning, and one for the secrets file if the
      answers diverge from ADR-0019's existing device-secret story
- [ ] Patch `docs/plugins.md`, `docs/schema.md`, and `docs/state.md` to match
- [ ] Write the implementation task(s) this grilling turns out to need
